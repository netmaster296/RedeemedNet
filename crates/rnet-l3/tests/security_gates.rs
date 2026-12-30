//! Adversarial exploit & proof test suite mapping 1:1 to every gate in
//! `SEC-L3-01..06` and `SEC-ALL-01..04`, plus end-to-end `PathNetworkLayer`,
//! `LegacyBorderTranslator`, `InterDomainLab`, and 2-AS `CrossHostAsNode` tests.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::rc::Rc;

use rnet_core::identity::RnetIdentity;
use rnet_core::traits::{LinkFrame, LinkLayer, PathNetworkLayer, PathPolicy};
use rnet_core::types::{magic, AsId, InterfaceId, JurisdictionTag, LinkId, NodeId};

use rnet_l3::{
    AsAuthority, AsTrustStore, BorderRouter, CrossHostAsNode, DropReason, ForwardAction,
    InterDomainLab, L3Endpoint, L3Error, L3Packet, LegacyBorderTranslator, LegacyPrefix,
    MemoryCarrier, PacketType, PathBeacon, PathDirection, PathSelector, PathSelectorConfig,
    FLAG_SRC_AUTH, L3_FIXED_HEADER_LEN, MAX_HOPS, MAX_PAYLOAD_LEN, MAX_PCB_PREFIXES,
};

const NOW: u64 = 1_750_000_000;

fn build_3as_authorities() -> (AsAuthority, AsAuthority, AsAuthority, AsTrustStore) {
    let as100 = AsAuthority::from_seed(
        AsId(100),
        JurisdictionTag::US,
        100,
        vec![LegacyPrefix::v4(Ipv4Addr::new(10, 100, 0, 0), 16).unwrap()],
    )
    .unwrap();
    let as200 = AsAuthority::from_seed(
        AsId(200),
        JurisdictionTag::CH,
        200,
        vec![LegacyPrefix::v4(Ipv4Addr::new(10, 200, 0, 0), 16).unwrap()],
    )
    .unwrap();
    let as400 = AsAuthority::from_seed(
        AsId(400),
        JurisdictionTag::US,
        400,
        vec![LegacyPrefix::v4(Ipv4Addr::new(10, 40, 0, 0), 16).unwrap()],
    )
    .unwrap();

    let mut trust = AsTrustStore::new();
    trust.register(as100.trust_anchor()).unwrap();
    trust.register(as200.trust_anchor()).unwrap();
    trust.register(as400.trust_anchor()).unwrap();

    (as100, as200, as400, trust)
}

fn build_3as_finalized_pcb(
    as100: &AsAuthority,
    as200: &AsAuthority,
    as400: &AsAuthority,
    trust: &AsTrustStore,
    nonce: [u8; 16],
    ts: u64,
    expiry: u64,
) -> PathBeacon {
    let b1 = PathBeacon::originate_with_nonce(
        as100,
        nonce,
        InterfaceId(1),
        AsId(200),
        PathDirection::Forward,
        ts,
        expiry,
        as100.authorized_prefixes().to_vec(),
    )
    .unwrap();
    let b2 = b1
        .extend(
            as200,
            trust,
            InterfaceId(1),
            InterfaceId(2),
            AsId(400),
            ts,
            expiry,
        )
        .unwrap();
    b2.finalize(as400, trust, InterfaceId(1), ts, expiry)
        .unwrap()
}

// =========================================================================
// SEC-L3-01: Beacon/BGP Prefix & Path Hijacking Immunity
// =========================================================================
#[test]
fn sec_l3_01_beacon_prefix_hijack_omit_insert_cycle_and_expiry_rejected() {
    let (as100, as200, as400, mut trust) = build_3as_authorities();
    let rogue_as = AsAuthority::from_seed(
        AsId(666),
        JurisdictionTag(999),
        666,
        vec![LegacyPrefix::v4(Ipv4Addr::new(10, 66, 0, 0), 16).unwrap()],
    )
    .unwrap();
    trust.register(rogue_as.trust_anchor()).unwrap();

    // Baseline: legitimate finalized PCB verifies and survives strict wire roundtrip
    let valid_pcb = build_3as_finalized_pcb(
        &as100,
        &as200,
        &as400,
        &trust,
        [0x11; 16],
        NOW,
        NOW + 3600,
    );
    let wire = valid_pcb.encode().unwrap();
    let decoded = PathBeacon::decode(&wire).unwrap();
    assert_eq!(decoded, valid_pcb);
    let verified = decoded.verify_finalized(&trust, NOW + 10).unwrap();
    assert_eq!(verified.src_as, AsId(100));
    assert_eq!(verified.dst_as, AsId(400));
    assert_eq!(verified.hops.len(), 3);

    // Attack 1a: Rogue AS hijacks Victim's exact prefix (10.40.0.0/16) AND more-specific subprefix (10.40.1.0/24)
    for hijacked_pfx in [
        LegacyPrefix::v4(Ipv4Addr::new(10, 40, 0, 0), 16).unwrap(),
        LegacyPrefix::v4(Ipv4Addr::new(10, 40, 1, 0), 24).unwrap(),
    ] {
        let hijack = PathBeacon::originate_local(&rogue_as, NOW, NOW + 3600, vec![hijacked_pfx])
            .unwrap();
        assert_eq!(
            hijack.verify_finalized(&trust, NOW + 1),
            Err(L3Error::UnauthorizedPrefix),
            "rogue prefix hijack {hijacked_pfx} must be rejected"
        );
    }

    // Attack 1b: Rogue AS signs beacon impersonating Victim AS 400
    let mut impersonated = PathBeacon::originate_local(&rogue_as, NOW, NOW + 3600, vec![]).unwrap();
    impersonated.origin_as = AsId(400);
    impersonated.hops[0].as_id = AsId(400);
    impersonated.hops[0].jurisdiction = JurisdictionTag::US;
    assert_eq!(
        impersonated.verify_finalized(&trust, NOW + 1),
        Err(L3Error::AuthFailed),
        "impersonated origin AS signed by attacker key must be rejected"
    );

    // Attack 1c: Untrusted/unregistered AS in PCB rejected fail-closed
    let unknown_as = AsAuthority::from_seed(AsId(777), JurisdictionTag::JP, 777, vec![]).unwrap();
    let unknown_pcb = PathBeacon::originate_local(&unknown_as, NOW, NOW + 3600, vec![]).unwrap();
    assert_eq!(
        unknown_pcb.verify_finalized(&trust, NOW + 1),
        Err(L3Error::UntrustedAs)
    );

    // Attack 1d: Omitted intermediate AS hop (AS 200 stripped from AS100->AS200->AS400)
    let mut omitted = valid_pcb.clone();
    omitted.hops.remove(1);
    assert_eq!(
        omitted.verify_finalized(&trust, NOW + 10),
        Err(L3Error::AuthFailed),
        "omitted intermediate AS hop must break chained Ed25519 signature"
    );

    // Attack 1e: Inserted rogue AS hop (AS 666 spliced between AS 100 and AS 200)
    let mut inserted = valid_pcb.clone();
    let rogue_hop = PathBeacon::originate_local(&rogue_as, NOW, NOW + 3600, vec![])
        .unwrap()
        .hops
        .remove(0);
    inserted.hops.insert(1, rogue_hop);
    assert!(
        inserted.verify_finalized(&trust, NOW + 10).is_err(),
        "inserted rogue AS hop must be rejected"
    );

    // Attack 1f: Cyclic AS path rejected both during extension AND on hand-crafted beacon
    let b1 = PathBeacon::originate(
        &as100,
        InterfaceId(1),
        AsId(200),
        NOW,
        NOW + 3600,
        vec![],
    )
    .unwrap();
    assert_eq!(
        b1.extend(
            &as200,
            &trust,
            InterfaceId(1),
            InterfaceId(2),
            AsId(100), // loops back to AS 100!
            NOW,
            NOW + 3600
        ),
        Err(L3Error::CyclicPath)
    );
    let mut cyclic_manual = valid_pcb.clone();
    cyclic_manual.hops[2].as_id = AsId(100);
    assert_eq!(
        cyclic_manual.verify_finalized(&trust, NOW + 10),
        Err(L3Error::CyclicPath)
    );

    // Attack 1g: Expired PCB, premature PCB, and tampered expiry field all rejected
    assert_eq!(
        valid_pcb.verify_finalized(&trust, NOW + 3601),
        Err(L3Error::Expired),
        "expired PCB must be rejected"
    );
    assert_eq!(
        valid_pcb.verify_finalized(&trust, NOW - 1),
        Err(L3Error::Expired),
        "premature PCB must be rejected"
    );
    let mut extended_exp = valid_pcb.clone();
    extended_exp.expiry = NOW + 7200;
    extended_exp.hops[0].expiry = NOW + 7200;
    assert_eq!(
        extended_exp.verify_finalized(&trust, NOW + 4000),
        Err(L3Error::AuthFailed),
        "tampering with PCB expiry breaks Ed25519 signature"
    );

    // Attack 1h: Rogue jurisdiction lie inside PCB rejected
    let lying_as = AsAuthority::from_seed(AsId(200), JurisdictionTag::US, 200, vec![]).unwrap();
    let lying_pcb = b1
        .finalize(&lying_as, &trust, InterfaceId(1), NOW, NOW + 3600)
        .unwrap();
    assert_eq!(
        lying_pcb.verify_finalized(&trust, NOW + 1),
        Err(L3Error::AuthFailed),
        "AS claiming false JurisdictionTag must be rejected"
    );
}

// =========================================================================
// SEC-L3-02: Hop Field Forgery, Truncation, Splicing & Mutation Immunity
// =========================================================================
#[test]
fn sec_l3_02_hop_field_forgery_truncation_splicing_and_mutation_rejected() {
    let (as100, as200, as400, trust) = build_3as_authorities();
    let host_a = RnetIdentity::from_seed(501);
    let host_b = RnetIdentity::from_seed(502);
    let cert_a = as100.issue_host_cert(host_a.node_id(), NOW + 3600).unwrap();

    // Redaction check (`SEC-CORE-05/06`) on AsSecretKey
    let dbg = format!("{:?}", as200.hf_secret());
    assert!(dbg.contains("[REDACTED]"));

    let pcb_a = build_3as_finalized_pcb(
        &as100,
        &as200,
        &as400,
        &trust,
        [0xAA; 16],
        NOW,
        NOW + 3600,
    );
    let path_a = pcb_a.verify_finalized(&trust, NOW + 5).unwrap();

    // Second valid path traversing the EXACT SAME ASes/interfaces/timestamp with fresh path_nonce!
    let pcb_b = build_3as_finalized_pcb(
        &as100,
        &as200,
        &as400,
        &trust,
        [0xBB; 16],
        NOW,
        NOW + 3600,
    );
    let path_b = pcb_b.verify_finalized(&trust, NOW + 5).unwrap();
    assert_ne!(
        path_a.hops[1].mac, path_b.hops[1].mac,
        "SEC-CORE-01: distinct path_nonce must produce fresh OTP pads & distinct HF MACs"
    );

    // SEC-CORE-01 (multi-egress fan-out proof): same AS stamping 2 branches of ONE
    // incoming transit beacon (identical path_nonce, ts, prev_hf_mac; different egress/expiry)
    // must derive distinct OTP pads and distinct MACs.
    let transit_b1 = PathBeacon::originate_with_nonce(
        &as100,
        [0xCC; 16],
        InterfaceId(1),
        AsId(200),
        PathDirection::Forward,
        NOW,
        NOW + 3600,
        vec![],
    )
    .unwrap();
    let fanout_local = transit_b1
        .finalize(&as200, &trust, InterfaceId(1), NOW, NOW + 3600)
        .unwrap();
    let fanout_ext = transit_b1
        .extend(
            &as200,
            &trust,
            InterfaceId(1),
            InterfaceId(2),
            AsId(400),
            NOW,
            NOW + 3600,
        )
        .unwrap();
    let fanout_exp = transit_b1
        .extend(
            &as200,
            &trust,
            InterfaceId(1),
            InterfaceId(2),
            AsId(400),
            NOW,
            NOW + 1800,
        )
        .unwrap();
    assert_ne!(fanout_local.hops[1].hop_mac, fanout_ext.hops[1].hop_mac);
    assert_ne!(fanout_ext.hops[1].hop_mac, fanout_exp.hops[1].hop_mac);
    assert_ne!(fanout_local.hops[1].hop_mac, fanout_exp.hops[1].hop_mac);

    let base_pkt = L3Packet::build_signed(
        PacketType::Data,
        &host_a,
        AsId(100),
        AsId(400),
        host_b.node_id(),
        path_a.path_nonce,
        path_a.path_timestamp,
        path_a.hops.clone(),
        Some(cert_a),
        1,
        b"authenticated payload".to_vec(),
    )
    .unwrap();

    let mut r100 = BorderRouter::new(
        AsId(100),
        JurisdictionTag::US,
        as100.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    );
    let mut r200 = BorderRouter::new(
        AsId(200),
        JurisdictionTag::CH,
        as200.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    );
    let mut r400 = BorderRouter::new(
        AsId(400),
        JurisdictionTag::US,
        as400.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    );

    // Baseline: authentic packet traverses AS 100 -> AS 200 -> AS 400 cleanly
    let fwd1 = match r100
        .forward_packet(InterfaceId::LOCAL, base_pkt.clone(), NOW + 5)
        .unwrap()
    {
        ForwardAction::Forward { egress, packet, .. } => {
            assert_eq!(egress, InterfaceId(1));
            assert_eq!(packet.curr_hf, 1);
            packet
        }
        _ => panic!("expected Forward from AS 100"),
    };
    let fwd2 = match r200
        .forward_packet(InterfaceId(1), fwd1.clone(), NOW + 5)
        .unwrap()
    {
        ForwardAction::Forward { egress, packet, .. } => {
            assert_eq!(egress, InterfaceId(2));
            assert_eq!(packet.curr_hf, 2);
            packet
        }
        _ => panic!("expected Forward from AS 200"),
    };
    assert!(matches!(
        r400.forward_packet(InterfaceId(1), fwd2.clone(), NOW + 5),
        Ok(ForwardAction::DeliverLocal { .. })
    ));

    // Attack 2a: Forged HF MAC — single-bit flip at every byte offset 0..16 rejected
    for byte_idx in 0..16 {
        let mut forged = fwd1.clone();
        forged.hops[1].mac[byte_idx] ^= 0x01;
        assert_eq!(
            r200.forward_packet(InterfaceId(1), forged, NOW + 5),
            Err(L3Error::Dropped(DropReason::HopFieldMacFailed)),
            "1-bit HF MAC flip at byte {byte_idx} must fail constant-time MAC check"
        );
    }

    // Attack 2b: Truncated intermediate HF (remove AS 200 -> [AS 100, AS 400])
    let mut trunc_mid = fwd2.clone();
    trunc_mid.hops.remove(1);
    trunc_mid.curr_hf = 1;
    assert_eq!(
        r400.forward_packet(InterfaceId(1), trunc_mid, NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed)),
        "truncating intermediate HF must break prev_hf_mac chaining at AS 400"
    );

    // Attack 2c: Truncated first HF (remove AS 100 -> [AS 200, AS 400])
    let mut trunc_first = fwd1.clone();
    trunc_first.hops.remove(0);
    trunc_first.curr_hf = 0;
    trunc_first.src_as = AsId(200);
    assert_eq!(
        r200.forward_packet(InterfaceId(1), trunc_first, NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed)),
        "truncating first HF must break prev_hf_mac chaining at AS 200"
    );

    // Attack 2d: Truncated last HF (remove AS 400 -> [AS 100, AS 200])
    let mut trunc_last = fwd1.clone();
    trunc_last.hops.pop();
    trunc_last.dst_as = AsId(200);
    assert_eq!(
        r200.forward_packet(InterfaceId(1), trunc_last, NOW + 5),
        Err(L3Error::Dropped(DropReason::TruncatedPath)),
        "truncating final HF must fail because AS 200 egress != LOCAL"
    );

    // Attack 2e: HF spliced from another valid path (same AS 200, same ifaces, different path_nonce!)
    let mut spliced = fwd1.clone();
    spliced.hops[1] = path_b.hops[1];
    assert_eq!(
        r200.forward_packet(InterfaceId(1), spliced.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed)),
        "HF spliced from another valid path must fail MAC check at spliced AS"
    );
    // Even if an attacker bypassed AS 200, AS 400's prev_hf_mac also rejects the splice!
    spliced.curr_hf = 2;
    assert_eq!(
        r400.forward_packet(InterfaceId(1), spliced, NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed)),
        "HF spliced from another valid path must also break downstream AS 400 chain"
    );

    // Attack 2f: Mutated ingress, egress, dir, expiry, path_timestamp, jurisdiction
    let mut mut_egress = fwd1.clone();
    mut_egress.hops[1].egress = InterfaceId(99);
    assert_eq!(
        r200.forward_packet(InterfaceId(1), mut_egress, NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed))
    );

    let mut mut_ingress = fwd1.clone();
    mut_ingress.hops[1].ingress = InterfaceId(9);
    assert_eq!(
        r200.forward_packet(InterfaceId(9), mut_ingress, NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed))
    );

    let mut mut_dir = fwd1.clone();
    mut_dir.hops[1].dir = PathDirection::Reverse;
    assert_eq!(
        r200.forward_packet(InterfaceId(1), mut_dir, NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed))
    );

    let mut mut_exp = fwd1.clone();
    mut_exp.hops[1].expiry += 60;
    assert_eq!(
        r200.forward_packet(InterfaceId(1), mut_exp, NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed))
    );

    let mut mut_ts = fwd1.clone();
    mut_ts.path_timestamp -= 1;
    assert_eq!(
        r200.forward_packet(InterfaceId(1), mut_ts, NOW + 5),
        Err(L3Error::Dropped(DropReason::HopFieldMacFailed))
    );
}

// =========================================================================
// SEC-L3-03: Source Spoofing Immunity
// =========================================================================
#[test]
fn sec_l3_03_source_spoofing_immunity() {
    let (as100, as200, as400, mut trust) = build_3as_authorities();
    let as600 = AsAuthority::from_seed(AsId(600), JurisdictionTag::GB, 600, vec![]).unwrap();
    trust.register(as600.trust_anchor()).unwrap();

    let victim = RnetIdentity::from_seed(801);
    let attacker = RnetIdentity::from_seed(802);
    let receiver = RnetIdentity::from_seed(803);

    let victim_cert = as100
        .issue_host_cert(victim.node_id(), NOW + 3600)
        .unwrap();
    let attacker_cert_as600 = as600
        .issue_host_cert(attacker.node_id(), NOW + 3600)
        .unwrap();
    let recv_cert = as400
        .issue_host_cert(receiver.node_id(), NOW + 3600)
        .unwrap();

    let pcb = build_3as_finalized_pcb(
        &as100,
        &as200,
        &as400,
        &trust,
        [0x33; 16],
        NOW,
        NOW + 3600,
    );
    let path = pcb.verify_finalized(&trust, NOW + 5).unwrap();

    let mut r100 = BorderRouter::new(
        AsId(100),
        JurisdictionTag::US,
        as100.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    );
    let mut dst_ep = L3Endpoint::new(
        receiver.clone(),
        AsId(400),
        Some(recv_cert),
        trust.clone(),
        PathPolicy::default(),
        MemoryCarrier::new(16),
    );
    dst_ep.set_clock(Some(NOW + 5));

    // Legitimate packet from victim in AS 100
    let mut legit = L3Packet::build_signed(
        PacketType::Data,
        &victim,
        AsId(100),
        AsId(400),
        receiver.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops.clone(),
        Some(victim_cert),
        1,
        b"legit message".to_vec(),
    )
    .unwrap();
    assert!(r100
        .forward_packet(InterfaceId::LOCAL, legit.clone(), NOW + 5)
        .is_ok());

    // Attack 3a: Attacker claims Victim's NodeId while signing with Attacker's own key
    let mut spoof_node_attacker_key = L3Packet::build_signed(
        PacketType::Data,
        &attacker,
        AsId(100),
        AsId(400),
        receiver.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops.clone(),
        Some(victim_cert),
        1,
        b"spoofed".to_vec(),
    )
    .unwrap();
    spoof_node_attacker_key.src_node = victim.node_id();
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, spoof_node_attacker_key.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::SourceAuthFailed))
    );
    spoof_node_attacker_key.curr_hf = 2;
    assert_eq!(
        dst_ep.verify_received_packet(&spoof_node_attacker_key),
        Err(L3Error::AuthFailed)
    );

    // Attack 3b: Attacker sets Victim's NodeId + Victim's Ed25519 pubkey + forged sig
    let mut spoof_forged_sig = legit.clone();
    spoof_forged_sig.source_auth.signature[0] ^= 0x80;
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, spoof_forged_sig.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::SourceAuthFailed))
    );
    spoof_forged_sig.curr_hf = 2;
    assert_eq!(
        dst_ep.verify_received_packet(&spoof_forged_sig),
        Err(L3Error::AuthFailed)
    );

    // Attack 3c: Payload tamper on genuine packet fails SourceAuth
    let mut payload_tamper = legit.clone();
    payload_tamper.payload[0] ^= 0x01;
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, payload_tamper.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::SourceAuthFailed))
    );
    payload_tamper.curr_hf = 2;
    assert_eq!(
        dst_ep.verify_received_packet(&payload_tamper),
        Err(L3Error::AuthFailed)
    );

    // Attack 3d: Attacker in AS 600 (with genuine AttackerNodeId) spoofs src_as = AS 100
    // using AS 600's cert OR missing cert -> rejected at ingress AND destination!
    let mut spoof_as = L3Packet::build_signed(
        PacketType::Data,
        &attacker,
        AsId(100),
        AsId(400),
        receiver.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops.clone(),
        Some(attacker_cert_as600),
        7,
        b"wrong as cert".to_vec(),
    )
    .unwrap();
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, spoof_as.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::SourceAuthFailed))
    );
    spoof_as.curr_hf = 2;
    assert_eq!(
        dst_ep.verify_received_packet(&spoof_as),
        Err(L3Error::AuthFailed)
    );

    // Attack 3e: Attacker transplants Victim's genuine AS 100 AsHostCert onto Attacker's packet
    let mut transplanted_cert = L3Packet::build_signed(
        PacketType::Data,
        &attacker,
        AsId(100),
        AsId(400),
        receiver.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops.clone(),
        Some(victim_cert), // certified for victim.node_id(), NOT attacker.node_id()!
        8,
        b"stolen cert".to_vec(),
    )
    .unwrap();
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, transplanted_cert.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::SourceAuthFailed))
    );
    transplanted_cert.curr_hf = 2;
    assert_eq!(
        dst_ep.verify_received_packet(&transplanted_cert),
        Err(L3Error::AuthFailed)
    );

    // Attack 3f: Missing AsHostCert rejected under hardened default; expired AsHostCert rejected
    let no_cert = L3Packet::build_signed(
        PacketType::Data,
        &victim,
        AsId(100),
        AsId(400),
        receiver.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops.clone(),
        None,
        9,
        b"no cert".to_vec(),
    )
    .unwrap();
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, no_cert, NOW + 5),
        Err(L3Error::Dropped(DropReason::SourceAuthFailed))
    );

    let expired_cert = as100.issue_host_cert(victim.node_id(), NOW).unwrap();
    let expired_pkt = L3Packet::build_signed(
        PacketType::Data,
        &victim,
        AsId(100),
        AsId(400),
        receiver.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops.clone(),
        Some(expired_cert),
        10,
        b"expired cert".to_vec(),
    )
    .unwrap();
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, expired_pkt, NOW + 5),
        Err(L3Error::Dropped(DropReason::SourceAuthFailed))
    );

    // Attack 3g: Local ingress allowlist blocks unauthorized host inside AS 100
    let mut allowed = BTreeSet::new();
    allowed.insert(victim.node_id());
    let mut strict_r100 = BorderRouter::new(
        AsId(100),
        JurisdictionTag::US,
        as100.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    )
    .with_allowed_local_nodes(allowed);
    let other_host = RnetIdentity::from_seed(809);
    let other_cert = as100
        .issue_host_cert(other_host.node_id(), NOW + 3600)
        .unwrap();
    let other_pkt = L3Packet::build_signed(
        PacketType::Data,
        &other_host,
        AsId(100),
        AsId(400),
        receiver.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops,
        Some(other_cert),
        1,
        b"blocked local host".to_vec(),
    )
    .unwrap();
    assert_eq!(
        strict_r100.forward_packet(InterfaceId::LOCAL, other_pkt, NOW + 5),
        Err(L3Error::Dropped(DropReason::SourceAuthFailed))
    );

    // Confirm legitimate packet still passes end-to-end at destination
    legit.curr_hf = 2;
    let delivered = dst_ep.verify_received_packet(&legit).unwrap();
    assert_eq!(delivered.src_as, AsId(100));
    assert_eq!(delivered.src_node, victim.node_id());
    assert_eq!(delivered.payload, b"legit message");
}

// =========================================================================
// SEC-L3-04: Routing Loop & Backward curr_hf Reset Immunity
// =========================================================================
#[test]
fn sec_l3_04_routing_loop_and_curr_hf_reset_immunity() {
    let (as100, as200, as400, trust) = build_3as_authorities();
    let host_a = RnetIdentity::from_seed(901);
    let host_b = RnetIdentity::from_seed(902);
    let cert_a = as100.issue_host_cert(host_a.node_id(), NOW + 3600).unwrap();

    let mut r100 = BorderRouter::new(
        AsId(100),
        JurisdictionTag::US,
        as100.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    );
    let mut r200 = BorderRouter::new(
        AsId(200),
        JurisdictionTag::CH,
        as200.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    );
    let mut r400 = BorderRouter::new(
        AsId(400),
        JurisdictionTag::US,
        as400.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    );

    // Attack 4a: Cyclic hop list [AS 100 -> AS 200 -> AS 100] even with GENUINE MACs!
    let nonce = [0x44; 16];
    let beta0 = rnet_l3::initial_hf_chain_seed(&nonce, NOW);
    let hf0 = as100.stamp_hop_field(
        &beta0,
        &nonce,
        NOW,
        InterfaceId::LOCAL,
        InterfaceId(1),
        PathDirection::Forward,
        NOW + 3600,
    );
    let hf1 = as200.stamp_hop_field(
        &hf0.mac,
        &nonce,
        NOW,
        InterfaceId(1),
        InterfaceId(2),
        PathDirection::Forward,
        NOW + 3600,
    );
    let hf2 = as100.stamp_hop_field(
        &hf1.mac,
        &nonce,
        NOW,
        InterfaceId(2),
        InterfaceId::LOCAL,
        PathDirection::Forward,
        NOW + 3600,
    );
    let cyclic_pkt = L3Packet::build_signed(
        PacketType::Data,
        &host_a,
        AsId(100),
        AsId(100),
        host_b.node_id(),
        nonce,
        NOW,
        vec![hf0, hf1, hf2],
        Some(cert_a),
        1,
        b"loop".to_vec(),
    )
    .unwrap();
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, cyclic_pkt, NOW + 1),
        Err(L3Error::Dropped(DropReason::CyclicPath)),
        "cyclic hop list must be dropped deterministically even with valid MACs"
    );

    // Attack 4b: Self-loop interface (ingress == egress on transit hop)
    let hf_selfloop = as200.stamp_hop_field(
        &hf0.mac,
        &nonce,
        NOW,
        InterfaceId(1),
        InterfaceId(1), // self-loop!
        PathDirection::Forward,
        NOW + 3600,
    );
    let hf_end = as400.stamp_hop_field(
        &hf_selfloop.mac,
        &nonce,
        NOW,
        InterfaceId(1),
        InterfaceId::LOCAL,
        PathDirection::Forward,
        NOW + 3600,
    );
    let selfloop_pkt = L3Packet::build_signed(
        PacketType::Data,
        &host_a,
        AsId(100),
        AsId(400),
        host_b.node_id(),
        nonce,
        NOW,
        vec![hf0, hf_selfloop, hf_end],
        Some(cert_a),
        2,
        b"selfloop".to_vec(),
    )
    .unwrap();
    assert_eq!(
        r100.forward_packet(InterfaceId::LOCAL, selfloop_pkt, NOW + 1),
        Err(L3Error::Dropped(DropReason::CyclicPath))
    );

    // Attack 4c/4d/4e: Backward curr_hf pointer reset attacks
    let pcb = build_3as_finalized_pcb(
        &as100,
        &as200,
        &as400,
        &trust,
        [0x45; 16],
        NOW,
        NOW + 3600,
    );
    let path = pcb.verify_finalized(&trust, NOW + 1).unwrap();
    let pkt = L3Packet::build_signed(
        PacketType::Data,
        &host_a,
        AsId(100),
        AsId(400),
        host_b.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops,
        Some(cert_a),
        3,
        b"normal".to_vec(),
    )
    .unwrap();

    // Forward AS 100 -> AS 200 -> AS 400
    let after_100 = match r100.forward_packet(InterfaceId::LOCAL, pkt, NOW + 1).unwrap() {
        ForwardAction::Forward { packet, .. } => packet,
        _ => panic!("expected forward"),
    };
    let after_200 = match r200
        .forward_packet(InterfaceId(1), after_100.clone(), NOW + 1)
        .unwrap()
    {
        ForwardAction::Forward { packet, .. } => packet,
        _ => panic!("expected forward"),
    };
    assert_eq!(after_200.curr_hf, 2);

    // Adversary resets curr_hf: 2 -> 1 and sends back to AS 200 on its egress link (if2)
    let mut reset_to_200 = after_200.clone();
    reset_to_200.curr_hf = 1;
    assert_eq!(
        r200.forward_packet(InterfaceId(2), reset_to_200.clone(), NOW + 1),
        Err(L3Error::Dropped(DropReason::WrongIngressInterface))
    );
    // Adversary resets curr_hf: 2 -> 1 and sends onward to AS 400
    assert_eq!(
        r400.forward_packet(InterfaceId(1), reset_to_200, NOW + 1),
        Err(L3Error::Dropped(DropReason::WrongAs))
    );
    // Adversary resets curr_hf: 1 -> 0 and sends back to AS 100 on external interface if1
    let mut reset_to_100 = after_100;
    reset_to_100.curr_hf = 0;
    assert_eq!(
        r100.forward_packet(InterfaceId(1), reset_to_100, NOW + 1),
        Err(L3Error::Dropped(DropReason::WrongIngressInterface))
    );
}

// =========================================================================
// SEC-L3-05: Geofence / Jurisdiction Bypass & Tag Tamper Immunity
// =========================================================================
#[test]
fn sec_l3_05_geofence_jurisdiction_bypass_and_tag_tamper_rejected() {
    let mut lab = InterDomainLab::build_standard_6as_topology(NOW).unwrap();
    let host_a = RnetIdentity::from_seed(1101);
    let host_b = RnetIdentity::from_seed(1102);
    let cert_a = lab
        .get_as(AsId(100))
        .unwrap()
        .authority
        .issue_host_cert(host_a.node_id(), NOW + 3600)
        .unwrap();
    let cert_b = lab
        .get_as(AsId(400))
        .unwrap()
        .authority
        .issue_host_cert(host_b.node_id(), NOW + 3600)
        .unwrap();

    let restricted_jur = JurisdictionTag(999);

    // Without geofencing, AS 500 (Jurisdiction 999) is fastest (2ms vs 10ms CH vs 20ms DE)
    let fastest_unrestricted = lab
        .get_as(AsId(100))
        .unwrap()
        .selector
        .select_path(AsId(400), &PathPolicy::default(), NOW + 5)
        .unwrap()
        .verified
        .clone();
    assert_eq!(fastest_unrestricted.hops[1].as_id, AsId(500));
    assert_eq!(fastest_unrestricted.hops[1].jurisdiction, restricted_jur);

    // Denylist geofence: forbid Jurisdiction 999 -> PathSelector MUST pick CH (AS 200)
    let deny_999 = PathPolicy {
        allowed_jurisdictions: vec![],
        denied_jurisdictions: vec![restricted_jur],
        max_hops: 8,
    };
    let chosen_ch = lab
        .get_as(AsId(100))
        .unwrap()
        .selector
        .select_path(AsId(400), &deny_999, NOW + 5)
        .unwrap()
        .verified
        .clone();
    assert_eq!(chosen_ch.hops[1].as_id, AsId(200));
    assert_eq!(chosen_ch.hops[1].jurisdiction, JurisdictionTag::CH);

    // Allowlist geofence: allow ONLY [US, DE] -> PathSelector MUST pick DE (AS 300)
    let allow_us_de = PathPolicy {
        allowed_jurisdictions: vec![JurisdictionTag::US, JurisdictionTag::DE],
        denied_jurisdictions: vec![],
        max_hops: 8,
    };
    let chosen_de = lab
        .get_as(AsId(100))
        .unwrap()
        .selector
        .select_path(AsId(400), &allow_us_de, NOW + 5)
        .unwrap()
        .verified
        .clone();
    assert_eq!(chosen_de.hops[1].as_id, AsId(300));

    // Impossible allowlist [US only] -> fails closed with NoPathAvailable
    let allow_us_only = PathPolicy {
        allowed_jurisdictions: vec![JurisdictionTag::US],
        denied_jurisdictions: vec![],
        max_hops: 8,
    };
    assert_eq!(
        lab.get_as(AsId(100))
            .unwrap()
            .selector
            .select_path(AsId(400), &allow_us_only, NOW + 5),
        Err(L3Error::NoPathAvailable)
    );

    // Attack 5a: Data-plane bypass — craft valid packet traversing AS 500 (Jurisdiction 999),
    // verify BOTH data-plane BorderRouter AND destination L3Endpoint with `deny_999` reject it!
    let forbidden_pkt = L3Packet::build_signed(
        PacketType::Data,
        &host_a,
        AsId(100),
        AsId(400),
        host_b.node_id(),
        fastest_unrestricted.path_nonce,
        fastest_unrestricted.path_timestamp,
        fastest_unrestricted.hops.clone(),
        Some(cert_a),
        1,
        b"geofence-violating".to_vec(),
    )
    .unwrap();

    // Configure AS 400's router to enforce deny_999 on the data plane
    lab.get_as_mut(AsId(400))
        .unwrap()
        .router
        .set_policy(deny_999.clone());
    assert_eq!(
        lab.forward_wire(AsId(100), InterfaceId::LOCAL, forbidden_pkt.encode().unwrap()),
        Err(L3Error::Dropped(DropReason::GeofenceDenied)),
        "data-plane BorderRouter must reject forbidden-jurisdiction packet"
    );

    let mut dst_ep = L3Endpoint::new(
        host_b.clone(),
        AsId(400),
        Some(cert_b),
        lab.trust_store().clone(),
        deny_999.clone(),
        MemoryCarrier::new(16),
    );
    dst_ep.set_clock(Some(NOW + 5));
    let mut delivered_forbidden = forbidden_pkt.clone();
    delivered_forbidden.curr_hf = 2;
    assert_eq!(
        dst_ep.verify_received_packet(&delivered_forbidden),
        Err(L3Error::PolicyDenied),
        "destination endpoint must reject forbidden-jurisdiction packet"
    );

    // Attack 5b: Tamper with JurisdictionTag byte in HopField (overwrite 999 -> CH 756)
    // to try to sneak past geofence! Must fail ALL FOUR independent defenses:
    // (1) data-plane trust-anchor check, (2) Ed25519 SourceAuth, (3) wc_mac_m127 HF MAC,
    // and (4) destination L3Endpoint trust-anchor check!
    let mut tampered_jur = forbidden_pkt.clone();
    tampered_jur.hops[1].jurisdiction = JurisdictionTag::CH;
    assert_eq!(
        lab.forward_wire(AsId(100), InterfaceId::LOCAL, tampered_jur.encode().unwrap()),
        Err(L3Error::Dropped(DropReason::GeofenceDenied)),
        "tampering JurisdictionTag must fail data-plane trust-anchor check at ingress router"
    );
    assert_eq!(
        tampered_jur.verify_source_auth(Some(lab.trust_store()), true, NOW + 5),
        Err(L3Error::AuthFailed),
        "tampering JurisdictionTag byte must fail Ed25519 SourceAuth verification"
    );
    // Even if tampered IN FLIGHT after AS 100, AS 500's router rejects it!
    tampered_jur.curr_hf = 1;
    let r500 = &mut lab.get_as_mut(AsId(500)).unwrap().router;
    assert_eq!(
        r500.forward_packet(InterfaceId(1), tampered_jur.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::GeofenceDenied)),
        "tampering JurisdictionTag in flight must fail router jurisdiction check"
    );
    // And direct HF MAC check with AS 500's secret key also fails cryptographically!
    let as500_secret = lab.get_as(AsId(500)).unwrap().authority.hf_secret();
    assert!(
        !as500_secret.verify_hf_mac(
            &tampered_jur.hops[0].mac,
            &tampered_jur.path_nonce,
            tampered_jur.path_timestamp,
            &tampered_jur.hops[1],
        ),
        "tampering JurisdictionTag byte must fail wc_mac_m127 HF MAC verification"
    );
    // And destination endpoint rejects it via trust-anchor cross-check!
    tampered_jur.curr_hf = 2;
    assert_eq!(
        dst_ep.verify_received_packet(&tampered_jur),
        Err(L3Error::PolicyDenied)
    );

    // Attack 5c: Colluding forbidden AS 500 genuinely stamps a valid wc_mac_m127 HopField
    // with `as_id = AS 500` while spoofing `jurisdiction = JurisdictionTag::CH` (bypassing PCB)!
    // Must be REJECTED fail-closed by BOTH data-plane BorderRouter AND destination L3Endpoint
    // via AsTrustStore cross-check (`SEC-L3-05`)!
    let collude_nonce = [0x5C; 16];
    let beta0 = rnet_l3::initial_hf_chain_seed(&collude_nonce, NOW);
    let hf0_collude = lab.get_as(AsId(100)).unwrap().authority.stamp_hop_field(
        &beta0,
        &collude_nonce,
        NOW,
        InterfaceId::LOCAL,
        InterfaceId(3),
        PathDirection::Forward,
        NOW + 3600,
    );
    // Colluding AS 500 computes a REAL MAC using AS 500's secret key over spoofed CH jurisdiction!
    let mut hf1_collude = rnet_l3::HopField {
        as_id: AsId(500),
        ingress: InterfaceId(1),
        egress: InterfaceId(2),
        jurisdiction: JurisdictionTag::CH, // SPOOFED (trusted anchor is JurisdictionTag(999))!
        dir: PathDirection::Forward,
        expiry: NOW + 3600,
        mac: [0u8; 16],
    };
    hf1_collude.mac = lab
        .get_as(AsId(500))
        .unwrap()
        .authority
        .hf_secret()
        .compute_hf_mac(&hf0_collude.mac, &collude_nonce, NOW, &hf1_collude);
    let hf2_collude = lab.get_as(AsId(400)).unwrap().authority.stamp_hop_field(
        &hf1_collude.mac,
        &collude_nonce,
        NOW,
        InterfaceId(3),
        InterfaceId::LOCAL,
        PathDirection::Forward,
        NOW + 3600,
    );
    let mut colluding_pkt = L3Packet::build_signed(
        PacketType::Data,
        &host_a,
        AsId(100),
        AsId(400),
        host_b.node_id(),
        collude_nonce,
        NOW,
        vec![hf0_collude, hf1_collude, hf2_collude],
        Some(cert_a),
        99,
        b"colluding-as500-bypass".to_vec(),
    )
    .unwrap();
    // 1. AS 100 ingress router catches mismatched AS 500 jurisdiction against AsTrustStore
    assert_eq!(
        lab.get_as_mut(AsId(100))
            .unwrap()
            .router
            .forward_packet(InterfaceId::LOCAL, colluding_pkt.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::GeofenceDenied)),
        "ingress BorderRouter must reject colluding-AS spoofed JurisdictionTag"
    );
    // 2. Even if injected directly at AS 400 (with deny_999), AS 400 router rejects it!
    colluding_pkt.curr_hf = 2;
    assert_eq!(
        lab.get_as_mut(AsId(400))
            .unwrap()
            .router
            .forward_packet(InterfaceId(3), colluding_pkt.clone(), NOW + 5),
        Err(L3Error::Dropped(DropReason::GeofenceDenied)),
        "destination BorderRouter must reject colluding-AS spoofed JurisdictionTag"
    );
    // 3. Destination L3Endpoint also rejects it via AsTrustStore cross-check!
    assert_eq!(
        dst_ep.verify_received_packet(&colluding_pkt),
        Err(L3Error::PolicyDenied),
        "destination L3Endpoint must reject colluding-AS spoofed JurisdictionTag"
    );
}

// =========================================================================
// SEC-L3-06: Amplification, Bounded Caches & Malformed Header Corpus Immunity
// =========================================================================
#[test]
fn sec_l3_06_amplification_bounded_cache_and_malformed_corpus_immunity() {
    let (as100, as200, as400, trust) = build_3as_authorities();
    let host_a = RnetIdentity::from_seed(1201);
    let host_b = RnetIdentity::from_seed(1202);
    let cert_a = as100.issue_host_cert(host_a.node_id(), NOW + 3600).unwrap();

    let pcb = build_3as_finalized_pcb(
        &as100,
        &as200,
        &as400,
        &trust,
        [0x66; 16],
        NOW,
        NOW + 3600,
    );
    let valid_pcb_wire = pcb.encode().unwrap();
    let path = pcb.verify_finalized(&trust, NOW + 1).unwrap();

    let pkt = L3Packet::build_signed(
        PacketType::Data,
        &host_a,
        AsId(100),
        AsId(400),
        host_b.node_id(),
        path.path_nonce,
        path.path_timestamp,
        path.hops,
        Some(cert_a),
        1,
        b"hello world".to_vec(),
    )
    .unwrap();
    let valid_pkt_wire = pkt.encode().unwrap();
    assert_eq!(L3Packet::decode(&valid_pkt_wire).unwrap(), pkt);

    let mut router = BorderRouter::new(
        AsId(100),
        JurisdictionTag::US,
        as100.hf_secret().clone_secret(),
        PathPolicy::default(),
        Some(trust.clone()),
    );

    // 1. 0B and every truncated prefix of valid packet & valid PCB -> Err, 0 panics
    assert!(L3Packet::decode(&[]).is_err());
    assert!(PathBeacon::decode(&[]).is_err());
    for cut in 0..valid_pkt_wire.len() {
        assert!(
            L3Packet::decode(&valid_pkt_wire[..cut]).is_err(),
            "truncated packet len={cut} must fail"
        );
        assert!(router
            .process_wire(InterfaceId(1), &valid_pkt_wire[..cut], NOW + 1)
            .is_err());
    }
    for cut in 0..valid_pcb_wire.len() {
        assert!(
            PathBeacon::decode(&valid_pcb_wire[..cut]).is_err(),
            "truncated PCB len={cut} must fail"
        );
    }

    // 2. Specific malformed header attack vectors
    let mut bad_cases: Vec<(&str, Vec<u8>)> = Vec::new();

    // Wrong magic
    let mut w = valid_pkt_wire.clone();
    w[0..4].copy_from_slice(&magic::MAGIC_L2);
    bad_cases.push(("wrong_magic", w));

    // Wrong version
    let mut w = valid_pkt_wire.clone();
    w[4] = 99;
    bad_cases.push(("wrong_version", w));

    // Invalid ptype (0 and Beacon=2 and 255)
    for bad_pt in [0u8, 2, 4, 255] {
        let mut w = valid_pkt_wire.clone();
        w[5] = bad_pt;
        bad_cases.push(("bad_ptype", w));
    }

    // hop_count == 0
    let mut w = valid_pkt_wire.clone();
    w[6] = 0;
    bad_cases.push(("hop_count_zero", w));

    // hop_count > MAX_HOPS
    let mut w = valid_pkt_wire.clone();
    w[6] = (MAX_HOPS as u8) + 1;
    bad_cases.push(("hop_count_over_max", w));

    // curr_hf == hop_count and curr_hf == 255
    let mut w = valid_pkt_wire.clone();
    w[7] = w[6];
    bad_cases.push(("curr_hf_eq_hop_count", w));
    let mut w = valid_pkt_wire.clone();
    w[7] = 255;
    bad_cases.push(("curr_hf_255", w));

    // Reserved flags set (0x0004) & stripped FLAG_SRC_AUTH (0x0000)
    let mut w = valid_pkt_wire.clone();
    w[80..82].copy_from_slice(&(FLAG_SRC_AUTH | 0x0004).to_be_bytes());
    bad_cases.push(("reserved_flags", w));
    let mut w = valid_pkt_wire.clone();
    w[80..82].copy_from_slice(&0u16.to_be_bytes());
    bad_cases.push(("missing_src_auth_flag", w));

    // payload_len == u32::MAX (must reject instantly without OOM!)
    let mut w = valid_pkt_wire.clone();
    w[82..86].copy_from_slice(&u32::MAX.to_be_bytes());
    bad_cases.push(("payload_len_u32_max", w));

    // payload_len == MAX_PAYLOAD_LEN + 1
    let mut w = valid_pkt_wire.clone();
    w[82..86].copy_from_slice(&((MAX_PAYLOAD_LEN as u32) + 1).to_be_bytes());
    bad_cases.push(("payload_len_over_max", w));

    // Truncated Hop Fields (header says 3 hops, buffer cut inside HF 2)
    let mut w = valid_pkt_wire.clone();
    w.truncate(L3_FIXED_HEADER_LEN + 24 + 50);
    bad_cases.push(("truncated_hfs", w));

    // Trailing garbage byte
    let mut w = valid_pkt_wire.clone();
    w.push(0xDE);
    bad_cases.push(("trailing_garbage", w));

    // Invalid HopField.dir byte (offset: 86 fixed + 24 meta + 4+2+2+2 = 120)
    let mut w = valid_pkt_wire.clone();
    w[L3_FIXED_HEADER_LEN + 24 + 10] = 2;
    bad_cases.push(("invalid_hf_dir", w));

    for (name, buf) in &bad_cases {
        assert!(
            L3Packet::decode(buf).is_err(),
            "malformed case `{name}` must return Err"
        );
        // Zero amplification: BorderRouter returns Dropped and emits 0 wire bytes
        assert!(
            matches!(
                router.process_wire(InterfaceId(1), buf, NOW + 1),
                Err(L3Error::Dropped(_))
            ),
            "router must silently drop `{name}`"
        );
    }

    // Malformed PCB bounds: hop_count=0, hop_count>MAX_HOPS, pfx_count>MAX_PCB_PREFIXES, trailing byte
    let mut bad_pcb = valid_pcb_wire.clone();
    bad_pcb[6] = 0;
    assert!(PathBeacon::decode(&bad_pcb).is_err());
    let mut bad_pcb = valid_pcb_wire.clone();
    bad_pcb[6] = (MAX_HOPS as u8) + 1;
    assert!(PathBeacon::decode(&bad_pcb).is_err());
    let mut bad_pcb = valid_pcb_wire.clone();
    bad_pcb[7] = (MAX_PCB_PREFIXES as u8) + 1;
    assert!(PathBeacon::decode(&bad_pcb).is_err());
    let mut bad_pcb = valid_pcb_wire.clone();
    bad_pcb.push(0xFF);
    assert!(PathBeacon::decode(&bad_pcb).is_err());

    // 3. Deterministic 2,000-sample fuzz corpus -> zero panics, bounded RAM
    let mut state: u64 = 0x5EED_CAFE_BABE_1337;
    let mut next_u64 = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    for i in 0..2000usize {
        let len = (next_u64() as usize) % 300;
        let mut buf = vec![0u8; len];
        if i % 3 == 0 && len >= 6 {
            buf[0..4].copy_from_slice(&magic::MAGIC_L3);
            buf[4] = magic::PROTOCOL_VERSION;
            buf[5] = ((next_u64() % 4) as u8).max(1);
            for b in &mut buf[6..] {
                *b = (next_u64() & 0xFF) as u8;
            }
        } else {
            for b in &mut buf {
                *b = (next_u64() & 0xFF) as u8;
            }
        }
        let _ = L3Packet::decode(&buf);
        let _ = PathBeacon::decode(&buf);
        let _ = router.process_wire(InterfaceId(1), &buf, NOW + 1);
    }

    // 4. Bounded beacon/path cache flood (10x capacity -> strictly <= caps, honest path survives!)
    let cfg = PathSelectorConfig {
        max_destinations: 4,
        max_paths_per_dest: 3,
        max_total_paths: 10,
        failure_cooldown_secs: 30,
    };
    let mut selector = PathSelector::new(AsId(100), cfg);
    // Insert legitimate path first
    selector
        .ingest_beacon(&pcb, &trust, NOW + 1, 5_000)
        .unwrap();

    // Flood with 100 distinct valid destinations/paths (10x max_total_paths!)
    let mut flood_trust = trust.clone();
    for k in 0..100u32 {
        let dst_id = AsId(2000 + k);
        let dst_auth =
            AsAuthority::from_seed(dst_id, JurisdictionTag::DE, 5000 + k as u64, vec![]).unwrap();
        flood_trust.register(dst_auth.trust_anchor()).unwrap();
        let b1 = PathBeacon::originate(
            &as100,
            InterfaceId(10 + (k % 5) as u16),
            dst_id,
            NOW,
            NOW + 3600,
            vec![],
        )
        .unwrap();
        let fin = b1
            .finalize(&dst_auth, &flood_trust, InterfaceId(1), NOW, NOW + 3600)
            .unwrap();
        let _ = selector.ingest_beacon(&fin, &flood_trust, NOW + 1, 20_000 + k);
        assert!(selector.total_paths() <= cfg.max_total_paths);
        assert!(selector.paths_for_dest(dst_id) <= cfg.max_paths_per_dest);
    }
    // Original legitimate path to AS 400 remains intact and selectable!
    let still_ok = selector
        .select_path(AsId(400), &PathPolicy::default(), NOW + 1)
        .unwrap();
    assert_eq!(still_ok.verified.dst_as, AsId(400));
}

// =========================================================================
// Integration: 6-AS InterDomainLab, Multipath Disjoint Failover & PathNetworkLayer
// =========================================================================
#[test]
fn integration_6as_multipath_failover_and_path_network_layer() {
    let mut lab = InterDomainLab::build_standard_6as_topology(NOW).unwrap();
    let host_a = RnetIdentity::from_seed(1301);
    let host_b = RnetIdentity::from_seed(1302);
    let cert_a = lab
        .get_as(AsId(100))
        .unwrap()
        .authority
        .issue_host_cert(host_a.node_id(), NOW + 3600)
        .unwrap();
    let cert_b = lab
        .get_as(AsId(400))
        .unwrap()
        .authority
        .issue_host_cert(host_b.node_id(), NOW + 3600)
        .unwrap();

    let policy = PathPolicy {
        allowed_jurisdictions: vec![],
        denied_jurisdictions: vec![JurisdictionTag(999)],
        max_hops: 8,
    };

    // Inspect AS-disjoint multipath set from AS 100 -> AS 400 excluding Jurisdiction 999
    let disjoint = lab
        .get_as(AsId(100))
        .unwrap()
        .selector
        .select_disjoint_paths(AsId(400), &policy, NOW + 5, 3);
    assert!(disjoint.len() >= 2, "must discover >= 2 AS-disjoint compliant paths");
    assert_eq!(disjoint[0].verified.hops[1].as_id, AsId(200)); // CH (10ms)
    assert_eq!(disjoint[1].verified.hops[1].as_id, AsId(300)); // DE (20ms)

    let primary_id = disjoint[0].id;
    let backup_id = disjoint[1].id;
    assert_ne!(primary_id, backup_id);

    // Wire up L3Endpoint (implementing rnet_core::traits::PathNetworkLayer)
    let mut ep_a = L3Endpoint::new(
        host_a.clone(),
        AsId(100),
        Some(cert_a),
        lab.trust_store().clone(),
        policy.clone(),
        MemoryCarrier::new(32),
    );
    ep_a.set_clock(Some(NOW + 5));
    for p in &disjoint {
        ep_a.selector_mut()
            .ingest_verified_path(p.verified.clone(), NOW + 5, p.rtt_us)
            .unwrap();
    }

    let mut ep_b = L3Endpoint::new(
        host_b.clone(),
        AsId(400),
        Some(cert_b),
        lab.trust_store().clone(),
        policy.clone(),
        MemoryCarrier::new(32),
    );
    ep_b.set_clock(Some(NOW + 5));

    // Send 1 via PathNetworkLayer -> travels AS 100 -> AS 200 (CH) -> AS 400
    ep_a.send_packet(AsId(400), host_b.node_id(), &policy, b"packet-via-ch")
        .unwrap();
    let (_, wire1) = ep_a.carrier_mut().pop_outbound().unwrap();
    let trace1 = lab
        .forward_wire(AsId(100), InterfaceId::LOCAL, wire1)
        .unwrap();
    let ases1: Vec<AsId> = trace1.traversed_ases.iter().map(|t| t.0).collect();
    assert_eq!(ases1, vec![AsId(100), AsId(200), AsId(400)]);

    ep_b.carrier_mut()
        .push_inbound(InterfaceId::LOCAL, trace1.delivered_packet.encode().unwrap())
        .unwrap();
    let recv1 = ep_b.recv_packet().unwrap().unwrap();
    assert_eq!(recv1.src_as, AsId(100));
    assert_eq!(recv1.src_node, host_a.node_id());
    assert_eq!(recv1.payload, b"packet-via-ch");

    // Simulate physical link cut between AS 100 and AS 200!
    lab.set_link_up(AsId(100), InterfaceId(1), false).unwrap();
    ep_a.send_packet(AsId(400), host_b.node_id(), &policy, b"will-hit-cut")
        .unwrap();
    let (_, wire_cut) = ep_a.carrier_mut().pop_outbound().unwrap();
    assert_eq!(
        lab.forward_wire(AsId(100), InterfaceId::LOCAL, wire_cut),
        Err(L3Error::NoPathAvailable)
    );

    // Mark primary path failed -> immediate multipath failover to AS-disjoint DE path (AS 300)!
    assert!(ep_a.selector_mut().mark_path_failed(primary_id, NOW + 5));
    ep_a.send_packet(AsId(400), host_b.node_id(), &policy, b"packet-via-de")
        .unwrap();
    let (_, wire2) = ep_a.carrier_mut().pop_outbound().unwrap();
    let trace2 = lab
        .forward_wire(AsId(100), InterfaceId::LOCAL, wire2)
        .unwrap();
    let ases2: Vec<AsId> = trace2.traversed_ases.iter().map(|t| t.0).collect();
    assert_eq!(ases2, vec![AsId(100), AsId(300), AsId(400)]);

    ep_b.carrier_mut()
        .push_inbound(InterfaceId::LOCAL, trace2.delivered_packet.encode().unwrap())
        .unwrap();
    let recv2 = ep_b.recv_packet().unwrap().unwrap();
    assert_eq!(recv2.payload, b"packet-via-de");
}

// =========================================================================
// Integration: AVX2 LegacyBorderTranslator (IPv4/IPv6 LPM + Anti-Hijack)
// =========================================================================
#[test]
fn integration_legacy_border_translator_ipv4_ipv6_lpm_and_anti_hijack() {
    let as100 = AsAuthority::from_seed(
        AsId(100),
        JurisdictionTag::US,
        2100,
        vec![
            LegacyPrefix::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
            LegacyPrefix::v4(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap(),
            LegacyPrefix::v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32).unwrap(),
        ],
    )
    .unwrap();
    let as400 = AsAuthority::from_seed(
        AsId(400),
        JurisdictionTag::CH,
        2400,
        vec![
            LegacyPrefix::v4(Ipv4Addr::new(10, 40, 0, 0), 16).unwrap(),
            LegacyPrefix::v6(Ipv6Addr::new(0x2001, 0xdb8, 0x400, 0, 0, 0, 0, 0), 48).unwrap(),
        ],
    )
    .unwrap();
    let rogue = AsAuthority::from_seed(AsId(666), JurisdictionTag(999), 2666, vec![]).unwrap();

    let mut trust = AsTrustStore::new();
    trust.register(as100.trust_anchor()).unwrap();
    trust.register(as400.trust_anchor()).unwrap();
    trust.register(rogue.trust_anchor()).unwrap();

    let n100 = RnetIdentity::from_seed(2101).node_id();
    let n400 = RnetIdentity::from_seed(2401).node_id();
    let n400_sub = RnetIdentity::from_seed(2402).node_id();
    let n_rogue = RnetIdentity::from_seed(2667).node_id();

    let mut xlat = LegacyBorderTranslator::new(8);
    // Insert IPv4 default /0, /8, /16, and /24 subprefix
    xlat.insert_verified(
        LegacyPrefix::v4(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap(),
        AsId(100),
        n100,
        &trust,
    )
    .unwrap();
    xlat.insert_verified(
        LegacyPrefix::v4(Ipv4Addr::new(10, 40, 0, 0), 16).unwrap(),
        AsId(400),
        n400,
        &trust,
    )
    .unwrap();
    xlat.insert_verified(
        LegacyPrefix::v4(Ipv4Addr::new(10, 40, 7, 0), 24).unwrap(),
        AsId(400),
        n400_sub,
        &trust,
    )
    .unwrap();
    xlat.insert_verified(
        LegacyPrefix::v6(Ipv6Addr::new(0x2001, 0xdb8, 0x400, 0, 0, 0, 0, 0), 48).unwrap(),
        AsId(400),
        n400,
        &trust,
    )
    .unwrap();

    // Anti-hijack: rogue AS 666 cannot poison translator with AS 400's prefix!
    assert_eq!(
        xlat.insert_verified(
            LegacyPrefix::v4(Ipv4Addr::new(10, 40, 7, 0), 24).unwrap(),
            AsId(666),
            n_rogue,
            &trust
        ),
        Err(L3Error::UnauthorizedPrefix)
    );

    // LPM specificity: 10.40.7.99 matches /24 (n400_sub), 10.40.8.1 matches /16 (n400), 192.0.2.10 matches /0 (n100)
    assert_eq!(
        xlat.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 40, 7, 99)))
            .unwrap()
            .target_node,
        n400_sub
    );
    assert_eq!(
        xlat.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 40, 8, 1)))
            .unwrap()
            .target_node,
        n400
    );
    assert_eq!(
        xlat.lookup_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
            .unwrap()
            .target_node,
        n100
    );

    // IPv4 /0 default route MUST NOT match an unrelated IPv6 address!
    assert!(xlat
        .lookup_ip(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)))
        .is_none());
    // Matching IPv6 /48 resolves to AS 400
    assert_eq!(
        xlat.lookup_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0x400, 0x1234, 0, 0, 0, 5
        )))
        .unwrap()
        .target_as,
        AsId(400)
    );

    // Reverse lookup works for egress border translation
    assert_eq!(
        xlat.reverse_lookup(AsId(400), n400_sub).unwrap().prefix,
        LegacyPrefix::v4(Ipv4Addr::new(10, 40, 7, 0), 24).unwrap()
    );
}

// =========================================================================
// Integration: 2-AS Cross-Host Forwarding over `LinkLayer` (Windows <-> Linux)
// =========================================================================

struct SharedBus {
    win_to_linux: VecDeque<LinkFrame>,
    linux_to_win: VecDeque<LinkFrame>,
}

struct MockLinkLayer {
    local_node: NodeId,
    peer_node: NodeId,
    is_win: bool,
    bus: Rc<RefCell<SharedBus>>,
}

impl LinkLayer for MockLinkLayer {
    type Error = L3Error;

    fn local_node_id(&self) -> NodeId {
        self.local_node
    }

    fn send_frame(
        &mut self,
        iface: InterfaceId,
        dst: NodeId,
        payload: &[u8],
    ) -> Result<(), Self::Error> {
        let frame = LinkFrame {
            link_id: LinkId(1),
            iface,
            src_node: self.local_node,
            dst_node: dst,
            payload: payload.to_vec(),
        };
        let mut bus = self.bus.borrow_mut();
        if self.is_win {
            bus.win_to_linux.push_back(frame);
        } else {
            bus.linux_to_win.push_back(frame);
        }
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<LinkFrame>, Self::Error> {
        let mut bus = self.bus.borrow_mut();
        if self.is_win {
            Ok(bus.linux_to_win.pop_front())
        } else {
            Ok(bus.win_to_linux.pop_front())
        }
    }

    fn active_neighbors(&self) -> Vec<(InterfaceId, NodeId, LinkId)> {
        vec![(InterfaceId(1), self.peer_node, LinkId(1))]
    }
}

#[test]
fn integration_2as_cross_host_forwarding_and_zero_amplification_mitm() {
    let win_as = AsAuthority::from_seed(
        AsId(100),
        JurisdictionTag::US,
        3001,
        vec![LegacyPrefix::v4(Ipv4Addr::new(192, 0, 2, 0), 24).unwrap()],
    )
    .unwrap();
    let linux_as = AsAuthority::from_seed(
        AsId(200),
        JurisdictionTag::CH,
        3002,
        vec![LegacyPrefix::v4(Ipv4Addr::new(10, 200, 0, 0), 16).unwrap()],
    )
    .unwrap();

    let mut trust = AsTrustStore::new();
    trust.register(win_as.trust_anchor()).unwrap();
    trust.register(linux_as.trust_anchor()).unwrap();

    let win_host = RnetIdentity::from_seed(3011);
    let linux_host = RnetIdentity::from_seed(3012);

    let bus = Rc::new(RefCell::new(SharedBus {
        win_to_linux: VecDeque::new(),
        linux_to_win: VecDeque::new(),
    }));
    let win_link = MockLinkLayer {
        local_node: win_host.node_id(),
        peer_node: linux_host.node_id(),
        is_win: true,
        bus: Rc::clone(&bus),
    };
    let linux_link = MockLinkLayer {
        local_node: linux_host.node_id(),
        peer_node: win_host.node_id(),
        is_win: false,
        bus: Rc::clone(&bus),
    };

    let policy = PathPolicy {
        allowed_jurisdictions: vec![JurisdictionTag::US, JurisdictionTag::CH],
        denied_jurisdictions: vec![],
        max_hops: 8,
    };

    let mut win_node = CrossHostAsNode::new(
        win_as,
        win_host.clone(),
        trust.clone(),
        policy.clone(),
        win_link,
        NOW + 3600,
    )
    .unwrap();
    let mut linux_node = CrossHostAsNode::new(
        linux_as,
        linux_host.clone(),
        trust,
        policy.clone(),
        linux_link,
        NOW + 3600,
    )
    .unwrap();

    win_node.set_clock(Some(NOW + 1));
    linux_node.set_clock(Some(NOW + 1));

    win_node
        .add_peer_link(InterfaceId(1), AsId(200), linux_host.node_id())
        .unwrap();
    linux_node
        .add_peer_link(InterfaceId(1), AsId(100), win_host.node_id())
        .unwrap();

    // 1. Exchange signed PathBeacons directly over the LinkLayer in both directions!
    win_node.send_beacon(InterfaceId(1), 3600).unwrap();
    linux_node.send_beacon(InterfaceId(1), 3600).unwrap();
    // Each side receives peer's transit PCB, verifies+finalizes it, and returns it
    assert!(linux_node.poll_once().unwrap());
    assert!(win_node.poll_once().unwrap());
    // Each side ingests the finalized PCB returned by peer
    assert!(win_node.poll_once().unwrap());
    assert!(linux_node.poll_once().unwrap());

    // 2. Bidirectional authenticated PathNetworkLayer packets across Windows AS <-> Linux AS!
    win_node
        .send_packet(
            AsId(200),
            linux_host.node_id(),
            &policy,
            b"win-to-linux-rnl3",
        )
        .unwrap();
    let pkt_on_linux = linux_node.recv_packet().unwrap().unwrap();
    assert_eq!(pkt_on_linux.src_as, AsId(100));
    assert_eq!(pkt_on_linux.src_node, win_host.node_id());
    assert_eq!(pkt_on_linux.payload, b"win-to-linux-rnl3");

    linux_node
        .send_packet(
            AsId(100),
            win_host.node_id(),
            &policy,
            b"linux-to-win-rnl3",
        )
        .unwrap();
    let pkt_on_win = win_node.recv_packet().unwrap().unwrap();
    assert_eq!(pkt_on_win.src_as, AsId(200));
    assert_eq!(pkt_on_win.src_node, linux_host.node_id());
    assert_eq!(pkt_on_win.payload, b"linux-to-win-rnl3");

    // 3. Inline wire MITM (1-bit tamper) + malformed probe -> SILENT DROP (0 reply bytes!)
    win_node
        .send_packet(AsId(200), linux_host.node_id(), &policy, b"tamper-me")
        .unwrap();
    {
        let mut b = bus.borrow_mut();
        let frame = b.win_to_linux.front_mut().unwrap();
        let last = frame.payload.len() - 1;
        frame.payload[last] ^= 0x01; // 1-bit payload tamper on wire!
    }
    assert_eq!(linux_node.recv_packet().unwrap(), None);
    // Zero error/amplification response sent back to Windows!
    assert!(bus.borrow().linux_to_win.is_empty());

    // Malformed garbage frame injected onto Linux link -> 0 reply bytes, stats.dropped++
    let dropped_before = linux_node.router().stats().dropped;
    bus.borrow_mut().win_to_linux.push_back(LinkFrame {
        link_id: LinkId(1),
        iface: InterfaceId(1),
        src_node: win_host.node_id(),
        dst_node: linux_host.node_id(),
        payload: vec![0xFF; 12],
    });
    assert_eq!(linux_node.recv_packet().unwrap(), None);
    assert!(bus.borrow().linux_to_win.is_empty());
    assert_eq!(linux_node.router().stats().dropped, dropped_before + 1);
}
