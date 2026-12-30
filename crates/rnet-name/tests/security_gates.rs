//! Dedicated 1:1 automated exploit & proof test suite for `rnet-name`
//! covering ALL gates in `SEC-NAME-01..05` and `SEC-ALL-03..04`.

use rnet_core::traits::{NameResolver, ResolvedRecord};
use rnet_core::{AsId, Epoch, NodeId, RnetIdentity};
use rnet_name::*;

fn make_witnesses(base_seed: u64, count: usize, threshold: usize) -> (Vec<WitnessNode>, WitnessPolicy) {
    let mut nodes = Vec::with_capacity(count);
    let mut keys = Vec::with_capacity(count);
    for i in 0..count {
        let id = RnetIdentity::from_seed(base_seed + i as u64);
        keys.push(id.ed25519_pub());
        nodes.push(WitnessNode::new(id));
    }
    let policy = WitnessPolicy::new(keys, threshold).expect("valid strict-majority witness policy");
    (nodes, policy)
}

fn make_honest_cluster(
    base_seed: u64,
    node_count: usize,
    config: DhtConfig,
    now_unix: u64,
) -> (DhtCluster, Vec<NodeId>) {
    let mut cluster = DhtCluster::new(config.clone()).unwrap();
    let mut ids = Vec::with_capacity(node_count);
    for i in 0..node_count {
        let id = RnetIdentity::from_seed(base_seed + i as u64);
        let as_id = AsId(65_000 + i as u32);
        let subnet = 0x0A00_0000 + ((i as u32) << 8);
        let node = DhtNode::new(
            id,
            as_id,
            subnet,
            format!("10.0.{i}.1:19055"),
            config.clone(),
        )
        .unwrap();
        ids.push(cluster.add_node(node));
    }
    cluster.bootstrap_mesh(now_unix);
    (cluster, ids)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

// =========================================================================
// SEC-NAME-01: Blinded Query Privacy & Wrong-Label AEAD Isolation
// =========================================================================

#[test]
fn sec_name_01_blinded_query_privacy_and_aead_isolation() {
    let now = 1_750_000_000u64;
    let (mut cluster, node_ids) = make_honest_cluster(100, 12, DhtConfig::default(), now);
    let (mut witnesses, policy) = make_witnesses(500, 5, 3);

    let mut zone = ZoneAuthority::from_identity_with_salt(RnetIdentity::from_seed(1), [0x11; 32]);
    let target = RnetIdentity::from_seed(2);
    let secret_label = "secret-vault-alpha";
    let secret_locator = "10.99.88.77:19055";
    let secret_cap = "vault:topsecret-cap";

    let signed = zone
        .upsert_endpoint(
            secret_label,
            target.ed25519_pub(),
            target.x25519_pub(),
            AsId(64512),
            Some(secret_locator.to_string()),
            vec![secret_cap.to_string()],
            now - 60,
            now + 3600,
        )
        .unwrap();

    let (sth, store_wire_frames) = zone
        .publish_to_cluster(&mut cluster, node_ids[0], &mut witnesses, &policy, now)
        .unwrap();
    assert!(!store_wire_frames.is_empty());

    // Resolve end-to-end via SovereignResolver
    let mut resolver = SovereignResolver::new(cluster, node_ids[1]).unwrap();
    resolver
        .add_petname("vaultcorp", zone.zone_key(), policy.clone())
        .unwrap();

    let resolved = resolver
        .resolve("secret-vault-alpha.vaultcorp", now)
        .unwrap();
    assert_eq!(resolved.target_node, target.node_id());
    assert_eq!(resolved.ed25519_pub, target.ed25519_pub());
    assert_eq!(resolved.x25519_pub, target.x25519_pub());
    assert_eq!(resolved.locator_hint.as_deref(), Some(secret_locator));

    // PROOF 1: ZERO plaintext label or record secrets in DHT storage OR wire RPC transcripts!
    let all_storage = resolver.cluster().dump_all_blinded_storage_bytes();
    assert!(!all_storage.is_empty());
    let mut all_wire = Vec::new();
    for f in &store_wire_frames {
        all_wire.extend_from_slice(f);
    }
    for f in resolver.last_wire_transcript() {
        all_wire.extend_from_slice(f);
    }
    assert!(!all_wire.is_empty());

    for sensitive in [
        secret_label.as_bytes(),
        b"vaultcorp",
        secret_locator.as_bytes(),
        secret_cap.as_bytes(),
        target.node_id().as_bytes().as_slice(),
        &target.ed25519_pub(),
        &target.x25519_pub(),
    ] {
        assert!(
            !contains_subslice(&all_storage, sensitive),
            "plaintext secret leaked into blinded DHT storage!"
        );
        assert!(
            !contains_subslice(&all_wire, sensitive),
            "plaintext secret leaked onto blinded DHT RPC wire!"
        );
    }

    // PROOF 2: Storage key blinding rotates cleanly across epoch_salt & differs across labels/zones
    let sk1 = derive_storage_key(&zone.zone_key(), &sth.epoch_salt, secret_label);
    let sk_other_label = derive_storage_key(&zone.zone_key(), &sth.epoch_salt, "other-label");
    let other_zone = ZoneKey::from_identity(&RnetIdentity::from_seed(99));
    let sk_other_zone = derive_storage_key(&other_zone, &sth.epoch_salt, secret_label);
    zone.rotate_epoch().unwrap();
    let sk_next_epoch = derive_storage_key(&zone.zone_key(), &zone.epoch_salt(), secret_label);
    assert_ne!(sk1, sk_other_label);
    assert_ne!(sk1, sk_other_zone);
    assert_ne!(sk1, sk_next_epoch);

    // PROOF 3: Box key is redacted in Debug & wrong-label / wrong-zone / tampered AAD fails AEAD!
    let bk = derive_box_key(&zone.zone_key(), secret_label).unwrap();
    assert!(format!("{bk:?}").contains("[REDACTED]"));

    let pt = signed.encode().unwrap();
    let enc_box =
        EncryptedRecordBox::seal(&zone.zone_key(), &sth.epoch_salt, secret_label, 1, &pt).unwrap();
    assert_eq!(
        enc_box.open(&zone.zone_key(), &sth.epoch_salt, secret_label).unwrap(),
        pt
    );

    // Wrong label decrypt MUST fail AEAD
    assert_eq!(
        enc_box.open(&zone.zone_key(), &sth.epoch_salt, "wrong-label"),
        Err(NameError::AuthenticationFailed)
    );
    // Wrong zone decrypt MUST fail AEAD
    assert_eq!(
        enc_box.open(&other_zone, &sth.epoch_salt, secret_label),
        Err(NameError::AuthenticationFailed)
    );
    // Wrong epoch_salt MUST fail storage_key / AAD binding
    assert_eq!(
        enc_box.open(&zone.zone_key(), &[0x22; 32], secret_label),
        Err(NameError::AuthenticationFailed)
    );
    // 1-bit flip in AAD version MUST fail AEAD
    let mut bad_ver = enc_box.clone();
    bad_ver.version ^= 1;
    assert_eq!(
        bad_ver.open(&zone.zone_key(), &sth.epoch_salt, secret_label),
        Err(NameError::AuthenticationFailed)
    );
    // 1-bit flip in AAD storage_key MUST fail AEAD
    let mut bad_sk = enc_box.clone();
    bad_sk.storage_key[0] ^= 0x80;
    assert_eq!(
        bad_sk.open(&zone.zone_key(), &sth.epoch_salt, secret_label),
        Err(NameError::AuthenticationFailed)
    );
    // 1-bit flip in box_salt, nonce, or ciphertext MUST fail AEAD
    let mut bad_salt = enc_box.clone();
    bad_salt.box_salt[3] ^= 0x01;
    assert_eq!(
        bad_salt.open(&zone.zone_key(), &sth.epoch_salt, secret_label),
        Err(NameError::AuthenticationFailed)
    );
    let mut bad_nonce = enc_box.clone();
    bad_nonce.nonce[5] ^= 0x04;
    assert_eq!(
        bad_nonce.open(&zone.zone_key(), &sth.epoch_salt, secret_label),
        Err(NameError::AuthenticationFailed)
    );
    let mut bad_ct = enc_box.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert_eq!(
        bad_ct.open(&zone.zone_key(), &sth.epoch_salt, secret_label),
        Err(NameError::AuthenticationFailed)
    );
}

// =========================================================================
// SEC-NAME-02: Record Forgery, Expiry, Premature & Rollback Replay Immunity
// =========================================================================

#[test]
fn sec_name_02_record_forgery_expiry_premature_and_rollback_immunity() {
    let now = 2_000_000u64;
    let zone_id = RnetIdentity::from_seed(201);
    let zone_key = ZoneKey::from_identity(&zone_id);
    let rogue_id = RnetIdentity::from_seed(202);
    let target = RnetIdentity::from_seed(203);

    let make_rec = |ver: u64, inc: u64, exp: u64| NameRecord {
        label_hash: hash_label(&zone_key, "api"),
        target_node: target.node_id(),
        target_as: AsId(65100),
        ed25519_pub: target.ed25519_pub(),
        x25519_pub: target.x25519_pub(),
        locator_hint: Some("198.51.100.20:19010".to_string()),
        capabilities: vec!["rpc:read".to_string()],
        monotonic_version: ver,
        inception_unix: inc,
        expiration_unix: exp,
        epoch: Epoch(1),
    };

    // Valid record boundary checks: exact inception and exact expiration succeed
    let valid = SignedNameRecord::sign(&zone_id, make_rec(1, now, now + 600)).unwrap();
    valid.verify(&zone_key, "api", now).unwrap();
    valid.verify(&zone_key, "api", now + 600).unwrap();

    // 1. Premature record rejected (`now < inception`)
    assert_eq!(
        valid.verify(&zone_key, "api", now - 1),
        Err(NameError::RecordPremature)
    );

    // 2. Expired record rejected (`now > expiration`)
    assert_eq!(
        valid.verify(&zone_key, "api", now + 601),
        Err(NameError::RecordExpired)
    );

    // 3. Forged signature (1-bit flip) rejected
    let mut forged_sig = valid.clone();
    forged_sig.signature[17] ^= 0x01;
    assert_eq!(
        forged_sig.verify(&zone_key, "api", now),
        Err(NameError::AuthenticationFailed)
    );

    // 4. Signed by rogue key impersonating zone rejected
    let rogue_signed = SignedNameRecord::sign(&rogue_id, make_rec(1, now, now + 600)).unwrap();
    assert_eq!(
        rogue_signed.verify(&zone_key, "api", now),
        Err(NameError::AuthenticationFailed)
    );

    // 5. Tampered payload fields after signing rejected
    let mut tampered_as = valid.clone();
    tampered_as.record.target_as = AsId(99999);
    assert_eq!(
        tampered_as.verify(&zone_key, "api", now),
        Err(NameError::AuthenticationFailed)
    );

    // 6. Cross-label transplantation rejected
    assert_eq!(
        valid.verify(&zone_key, "admin", now),
        Err(NameError::AuthenticationFailed)
    );

    // 7. Mismatched target_node != H(ed25519_pub) rejected even if zone signs it
    let mut bad_binding = make_rec(1, now, now + 600);
    bad_binding.target_node = NodeId::from_bytes([0x44; 32]);
    assert_eq!(
        SignedNameRecord::sign(&zone_id, bad_binding),
        Err(NameError::AuthenticationFailed)
    );

    // 8. Low-order all-zero X25519 public key rejected
    let mut weak_x = make_rec(1, now, now + 600);
    weak_x.x25519_pub = [0u8; 32];
    assert_eq!(
        SignedNameRecord::sign(&zone_id, weak_x),
        Err(NameError::AuthenticationFailed)
    );

    // 9. Monotonic version rollback replay attack rejected end-to-end!
    let (mut cluster, node_ids) = make_honest_cluster(300, 8, DhtConfig::default(), now);
    let (mut witnesses, policy) = make_witnesses(350, 3, 2);
    let mut zone = ZoneAuthority::from_identity_with_salt(zone_id.clone(), [0x33; 32]);

    let rec_v1 = zone
        .upsert_endpoint(
            "api",
            target.ed25519_pub(),
            target.x25519_pub(),
            AsId(65100),
            Some("198.51.100.20:19010".to_string()),
            vec!["v1".to_string()],
            now - 100,
            now + 10_000,
        )
        .unwrap();
    let sth_v1 = zone.commit_and_cosign(&mut witnesses, &policy, now).unwrap();
    let proof_v1 = zone
        .smt()
        .prove_inclusion(&rec_v1.record.label_hash)
        .unwrap();
    let bundle_v1 = SignedRecordBundle {
        entry: ZoneEntry::Endpoint(rec_v1.clone()),
        smt_proof: proof_v1,
        sth_tree_version: sth_v1.tree_version,
    };

    // Advance to version 2 (e.g., rotating compromised target key)
    let new_target = RnetIdentity::from_seed(204);
    let _rec_v2 = zone
        .upsert_endpoint(
            "api",
            new_target.ed25519_pub(),
            new_target.x25519_pub(),
            AsId(65101),
            Some("198.51.100.20:19011".to_string()),
            vec!["v2".to_string()],
            now - 100,
            now + 10_000,
        )
        .unwrap();
    let (sth_v2, _) = zone
        .publish_to_cluster(&mut cluster, node_ids[0], &mut witnesses, &policy, now + 10)
        .unwrap();

    let mut resolver = SovereignResolver::new(cluster, node_ids[1]).unwrap();
    resolver
        .add_petname("prod", zone.zone_key(), policy.clone())
        .unwrap();

    // Resolver sees version 2
    let r2 = resolver.resolve("api.prod", now + 10).unwrap();
    assert_eq!(r2.target_node, new_target.node_id());
    assert_eq!(resolver.pinned_sth(&zone_key).unwrap().tree_version, 2);

    // Attack A: Replay genuinely signed, unexpired v1 bundle against v1 STH -> REJECTED!
    assert_eq!(
        resolver.verify_bundle_against_sth(&zone_key, "api", &sth_v1, &bundle_v1, now + 20),
        Err(NameError::RollbackDetected)
    );

    // Attack B: Replay valid older v1 STH against pinned v2 STH -> REJECTED!
    assert_eq!(
        resolver.verify_and_pin_sth(&zone_key, &policy, &sth_v1, None),
        Err(NameError::RollbackDetected)
    );

    // Attack C: Same-version equivocation (same v2 version number, different target record) -> REJECTED!
    let evil_target = RnetIdentity::from_seed(205);
    let evil_rec_v2 = NameRecord {
        label_hash: hash_label(&zone_key, "api"),
        target_node: evil_target.node_id(),
        target_as: AsId(66666),
        ed25519_pub: evil_target.ed25519_pub(),
        x25519_pub: evil_target.x25519_pub(),
        locator_hint: Some("6.6.6.6:19011".to_string()),
        capabilities: vec!["evil".to_string()],
        monotonic_version: 2,
        inception_unix: now - 100,
        expiration_unix: now + 10_000,
        epoch: Epoch(1),
    };
    let evil_signed_v2 = SignedNameRecord::sign(&zone_id, evil_rec_v2).unwrap();
    let mut evil_smt = SparseMerkleTree::new();
    let evil_entry = ZoneEntry::Endpoint(evil_signed_v2);
    evil_smt.update(evil_entry.label_hash(), evil_entry.value_hash().unwrap());
    let evil_proof = evil_smt.prove_inclusion(&evil_entry.label_hash()).unwrap();
    let mut fake_sth_v2 = sth_v2.clone();
    fake_sth_v2.smt_root = evil_smt.root();
    let evil_bundle_v2 = SignedRecordBundle {
        entry: evil_entry,
        smt_proof: evil_proof,
        sth_tree_version: fake_sth_v2.tree_version,
    };
    assert_eq!(
        resolver.verify_bundle_against_sth(
            &zone_key,
            "api",
            &fake_sth_v2,
            &evil_bundle_v2,
            now + 20
        ),
        Err(NameError::EquivocationDetected)
    );
}

// =========================================================================
// SEC-NAME-03: Split-View Equivocation Detection (SMT + Witness Quorum + Consistency)
// =========================================================================

#[test]
fn sec_name_03_split_view_equivocation_smt_forgery_and_witness_quorum() {
    let now = 3_000_000u64;
    let (mut witnesses, policy) = make_witnesses(700, 5, 3);

    // 1. Policy validation enforces strict majority (`2 * threshold > N`) and rejects duplicates
    let wkeys = policy.witnesses.clone();
    assert!(WitnessPolicy::new(wkeys.clone(), 0).is_err());
    assert!(WitnessPolicy::new(wkeys.clone(), 2).is_err()); // 2*2 <= 5 rejected!
    assert!(WitnessPolicy::new(vec![wkeys[0], wkeys[0], wkeys[1]], 2).is_err());

    let malicious_zone_id = RnetIdentity::from_seed(777);
    let zone_key = ZoneKey::from_identity(&malicious_zone_id);
    let alice_target = RnetIdentity::from_seed(778);
    let mitm_target = RnetIdentity::from_seed(779);

    // Build two conflicting valid zone-signed views for "bank" at tree_version = 1
    let mut zone_view_a =
        ZoneAuthority::from_identity_with_salt(malicious_zone_id.clone(), [0xA1; 32]);
    let rec_alice = zone_view_a
        .upsert_endpoint(
            "bank",
            alice_target.ed25519_pub(),
            alice_target.x25519_pub(),
            AsId(65001),
            Some("198.51.100.20:19020".to_string()),
            vec!["bank".to_string()],
            now - 10,
            now + 3600,
        )
        .unwrap();

    // Honest witnesses {0, 1, 2} co-sign View A (3/5 quorum achieved)
    let sth_a = zone_view_a
        .commit_and_cosign(&mut witnesses[0..3], &policy, now)
        .unwrap();
    sth_a.verify_with_quorum(&zone_key, &policy).unwrap();

    // ATTACK A (Split-View at same version): Malicious zone tries to get witnesses {2, 3, 4}
    // to co-sign conflicting View B for Bob!
    let mut zone_view_b =
        ZoneAuthority::from_identity_with_salt(malicious_zone_id.clone(), [0xA1; 32]);
    let rec_mitm = zone_view_b
        .upsert_endpoint(
            "bank",
            mitm_target.ed25519_pub(),
            mitm_target.x25519_pub(),
            AsId(66666),
            Some("203.0.113.66:19020".to_string()),
            vec!["bank".to_string()],
            now - 10,
            now + 3600,
        )
        .unwrap();

    // Direct call to witness 2 (in intersection of {0,1,2} and {2,3,4}) MUST catch EquivocationDetected!
    let mut smt_b = SparseMerkleTree::new();
    let entry_b = ZoneEntry::Endpoint(rec_mitm.clone());
    smt_b.update(entry_b.label_hash(), entry_b.value_hash().unwrap());
    let log_leaf_b = sth_log_leaf_hash(&zone_key, 1, Epoch(1), &[0xA1; 32], &smt_b.root());
    let mut sth_b_unsigned = SignedTreeHead::sign_zone(
        &malicious_zone_id,
        1,
        Epoch(1),
        [0xA1; 32],
        smt_b.root(),
        [0u8; 32],
        log_leaf_b,
        vec![],
        now,
    )
    .unwrap();
    assert_eq!(
        witnesses[2].cosign_sth(&sth_b_unsigned, None),
        Err(NameError::EquivocationDetected)
    );
    // Even if witnesses 3 and 4 haven't seen View A yet, they yield only 2/5 -> UNDER QUORUM!
    assert_eq!(
        zone_view_b.commit_and_cosign(&mut witnesses[2..5], &policy, now),
        Err(NameError::InsufficientWitnessQuorum)
    );

    // ATTACK B (Under-quorum, duplicate witness stuffing, rogue witness, forged witness/zone sigs):
    // B1: Under-quorum (2 valid sigs < threshold 3)
    sth_b_unsigned
        .witness_sigs
        .push(witnesses[3].cosign_sth(&sth_b_unsigned, None).unwrap());
    sth_b_unsigned
        .witness_sigs
        .push(witnesses[4].cosign_sth(&sth_b_unsigned, None).unwrap());
    assert_eq!(
        sth_b_unsigned.verify_with_quorum(&zone_key, &policy),
        Err(NameError::InsufficientWitnessQuorum)
    );

    // B2: Duplicate witness signature stuffing (repeating witness 3's valid signature!)
    let mut dup_sth = sth_b_unsigned.clone();
    let dup_sig = dup_sth.witness_sigs[0].clone();
    dup_sth.witness_sigs.push(dup_sig);
    assert_eq!(
        dup_sth.verify_with_quorum(&zone_key, &policy),
        Err(NameError::InsufficientWitnessQuorum)
    );

    // B3: Rogue untrusted witness added to reach count 3
    let mut rogue_witness = WitnessNode::new(RnetIdentity::from_seed(999));
    let mut rogue_sth = sth_b_unsigned.clone();
    rogue_sth
        .witness_sigs
        .push(rogue_witness.cosign_sth(&rogue_sth, None).unwrap());
    assert_eq!(
        rogue_sth.verify_with_quorum(&zone_key, &policy),
        Err(NameError::InsufficientWitnessQuorum)
    );

    // B4: 1-bit flip in witness signature on valid sth_a
    let mut bad_wsig = sth_a.clone();
    bad_wsig.witness_sigs[0].signature[10] ^= 0x01;
    assert_eq!(
        bad_wsig.verify_with_quorum(&zone_key, &policy),
        Err(NameError::AuthenticationFailed)
    );

    // B5: 1-bit flip in zone signature on valid sth_a
    let mut bad_zsig = sth_a.clone();
    bad_zsig.zone_signature[0] ^= 0x80;
    assert_eq!(
        bad_zsig.verify_with_quorum(&zone_key, &policy),
        Err(NameError::AuthenticationFailed)
    );

    // ATTACK C (Uncommitted zone-signed MITM record & Forged SMT proofs):
    let valid_proof_a = zone_view_a
        .smt()
        .prove_inclusion(&rec_alice.record.label_hash)
        .unwrap();
    let entry_a = ZoneEntry::Endpoint(rec_alice.clone());
    valid_proof_a
        .verify(
            &sth_a.smt_root,
            &entry_a.label_hash(),
            &entry_a.value_hash().unwrap(),
        )
        .unwrap();

    // MITM record is genuinely signed by zone, yet NOT committed in sth_a.smt_root -> REJECTED!
    assert_eq!(
        valid_proof_a.verify(
            &sth_a.smt_root,
            &entry_b.label_hash(),
            &entry_b.value_hash().unwrap(),
        ),
        Err(NameError::InvalidSmtProof)
    );
    // Forged SMT proof: flipped bitmap bit
    let mut forged_bm = valid_proof_a.clone();
    forged_bm.sibling_bitmap[0] ^= 0x01;
    assert_eq!(
        forged_bm.verify(
            &sth_a.smt_root,
            &entry_a.label_hash(),
            &entry_a.value_hash().unwrap(),
        ),
        Err(NameError::InvalidSmtProof)
    );
    // Forged SMT proof: extra sibling appended
    let mut extra_sib = valid_proof_a.clone();
    extra_sib.siblings.push([0x55; 32]);
    assert_eq!(
        extra_sib.verify(
            &sth_a.smt_root,
            &entry_a.label_hash(),
            &entry_a.value_hash().unwrap(),
        ),
        Err(NameError::InvalidSmtProof)
    );
    // Forged SMT proof: tampered sibling hash in multi-leaf tree
    let _other = zone_view_a
        .upsert_endpoint(
            "mail",
            alice_target.ed25519_pub(),
            alice_target.x25519_pub(),
            AsId(65001),
            None,
            vec![],
            now - 10,
            now + 3600,
        )
        .unwrap();
    let sth_a2 = zone_view_a
        .commit_and_cosign(&mut witnesses[0..3], &policy, now + 5)
        .unwrap();
    let proof_a2 = zone_view_a
        .smt()
        .prove_inclusion(&rec_alice.record.label_hash)
        .unwrap();
    assert!(!proof_a2.siblings.is_empty());
    let mut flipped_sib = proof_a2.clone();
    flipped_sib.siblings[0][7] ^= 0x02;
    assert_eq!(
        flipped_sib.verify(
            &sth_a2.smt_root,
            &entry_a.label_hash(),
            &entry_a.value_hash().unwrap(),
        ),
        Err(NameError::InvalidSmtProof)
    );

    // ATTACK D (Forked history caught by RFC 6962 consistency proof & Alice<->Bob gossip!):
    // Suppose a compromised witness subset ever signed a conflicting forked v1 -> v2_fork history.
    let (mut rogue_set, rogue_policy) = make_witnesses(800, 3, 2);
    let mut honest_z = ZoneAuthority::from_identity_with_salt(malicious_zone_id.clone(), [0xB1; 32]);
    honest_z
        .upsert_endpoint(
            "bank",
            alice_target.ed25519_pub(),
            alice_target.x25519_pub(),
            AsId(65001),
            None,
            vec![],
            now,
            now + 3600,
        )
        .unwrap();
    let h_sth1 = honest_z
        .commit_and_cosign(&mut rogue_set, &rogue_policy, now)
        .unwrap();
    honest_z
        .upsert_endpoint(
            "bank",
            alice_target.ed25519_pub(),
            alice_target.x25519_pub(),
            AsId(65001),
            Some("198.51.100.20:19021".to_string()),
            vec![],
            now,
            now + 3600,
        )
        .unwrap();
    let h_sth2 = honest_z
        .commit_and_cosign(&mut rogue_set, &rogue_policy, now + 10)
        .unwrap();
    let h_cp_1_2 = honest_z.sth_log().prove_consistency(1, 2).unwrap();

    // Independent forked zone state using fresh witness copies (simulating total witness collusion)
    let (mut fork_w, _) = make_witnesses(800, 3, 2);
    let mut fork_z = ZoneAuthority::from_identity_with_salt(malicious_zone_id.clone(), [0xB1; 32]);
    fork_z
        .upsert_endpoint(
            "bank",
            mitm_target.ed25519_pub(),
            mitm_target.x25519_pub(),
            AsId(66666),
            None,
            vec![],
            now,
            now + 3600,
        )
        .unwrap();
    let f_sth1 = fork_z
        .commit_and_cosign(&mut fork_w, &rogue_policy, now)
        .unwrap();
    fork_z
        .upsert_endpoint(
            "bank",
            mitm_target.ed25519_pub(),
            mitm_target.x25519_pub(),
            AsId(66666),
            Some("6.6.6.6:19021".to_string()),
            vec![],
            now,
            now + 3600,
        )
        .unwrap();
    let f_sth2 = fork_z
        .commit_and_cosign(&mut fork_w, &rogue_policy, now + 10)
        .unwrap();
    let f_cp_1_2 = fork_z.sth_log().prove_consistency(1, 2).unwrap();

    // Alice pins h_sth1, upgrades cleanly to h_sth2 with honest consistency proof
    let (cluster, node_ids) = make_honest_cluster(850, 4, DhtConfig::default(), now);
    let mut alice_resolver = SovereignResolver::new(cluster, node_ids[0]).unwrap();
    alice_resolver
        .verify_and_pin_sth(&zone_key, &rogue_policy, &h_sth1, None)
        .unwrap();
    // Forked v2 cannot extend honest v1 -> caught!
    assert_eq!(
        alice_resolver.verify_and_pin_sth(&zone_key, &rogue_policy, &f_sth2, Some(&f_cp_1_2)),
        Err(NameError::EquivocationDetected)
    );
    // Honest upgrade v1 -> v2 succeeds!
    alice_resolver
        .verify_and_pin_sth(&zone_key, &rogue_policy, &h_sth2, Some(&h_cp_1_2))
        .unwrap();

    // Gossip from Bob carrying conflicting f_sth2 (or f_sth1) yields cryptographic EquivocationEvidence!
    let ev = alice_resolver
        .detect_gossip_equivocation(&zone_key, &rogue_policy, &f_sth2, None)
        .unwrap()
        .expect("gossip must detect split-view equivocation");
    assert_eq!(ev.zone_key, zone_key);
    assert_ne!(ev.sth_a.smt_root, ev.sth_b.smt_root);

    assert_eq!(
        verify_sth_consistency(&f_sth1, &h_sth2, Some(&h_cp_1_2)),
        Err(NameError::EquivocationDetected)
    );

    // ATTACK E ([FINDING-NAME-1]): Malicious zone signs STH_2_EVIL with smt_root = R_MITM
    // while setting log_root = H(L1_HONEST, L2_HONEST) (uncoupled smt_root vs transparency log)!
    let mut uncoupled_sth2 = h_sth2.clone();
    uncoupled_sth2.smt_root = [0xDE; 32]; // R_MITM != R_HONEST committed in log_root!
    uncoupled_sth2.witness_sigs.clear();
    let uncoupled_body = uncoupled_sth2.canonical_body().unwrap();
    uncoupled_sth2.zone_signature = malicious_zone_id
        .sign(b"rnet-v1:name:sth-zone", &uncoupled_body)
        .unwrap();
    assert_eq!(
        uncoupled_sth2.verify_zone_signature(&zone_key),
        Err(NameError::InvalidSmtProof)
    );
    assert_eq!(
        rogue_set[0].cosign_sth(&uncoupled_sth2, Some(&h_cp_1_2)),
        Err(NameError::InvalidSmtProof)
    );
    assert_eq!(
        alice_resolver.verify_and_pin_sth(&zone_key, &rogue_policy, &uncoupled_sth2, Some(&h_cp_1_2)),
        Err(NameError::InvalidSmtProof)
    );
    // DhtNode::store_sth also rejects uncoupled STH_2_EVIL and wrong log_leaves tip!
    let mut dht_check = DhtNode::new(
        RnetIdentity::from_seed(890),
        AsId(65890),
        65890,
        "10.89.0.1:19000",
        DhtConfig::default(),
    )
    .unwrap();
    assert_eq!(
        dht_check.store_sth(uncoupled_sth2.clone(), vec![]),
        Err(NameError::InvalidSmtProof)
    );

    // ATTACK F ([FINDING-NAME-2]): Witness-stripping overwrite DoS, corrupt witness sig,
    // log_leaves wiping, and cross-version split-view detection on unpinned resolver!
    let h_leaves_v1 = vec![h_sth1.log_leaf_hash()];
    dht_check.store_sth(h_sth1.clone(), h_leaves_v1.clone()).unwrap();
    // Stripping witness_sigs at same version MUST fail and preserve stored STH!
    let mut stripped_sth1 = h_sth1.clone();
    stripped_sth1.witness_sigs.clear();
    assert_eq!(
        dht_check.store_sth(stripped_sth1, vec![]),
        Err(NameError::InsufficientWitnessQuorum)
    );
    // Injecting corrupt witness sig MUST fail!
    let mut corrupt_ws_sth1 = h_sth1.clone();
    corrupt_ws_sth1.witness_sigs[0].signature[0] ^= 0xFF;
    assert_eq!(
        dht_check.store_sth(corrupt_ws_sth1, h_leaves_v1.clone()),
        Err(NameError::AuthenticationFailed)
    );
    // [FINDING-NAME-2b] Rogue witness-signature replacement DoS: attacker replaces {W0, W1, W2}
    // with 3 freshly-generated valid rogue witness keys {R0, R1, R2} -> existing trusted sigs MUST survive!
    let mut rogue_replaced_sth1 = h_sth1.clone();
    rogue_replaced_sth1.witness_sigs.clear();
    let r_body = rogue_replaced_sth1.canonical_body().unwrap();
    for rseed in 9900..9903u64 {
        let rid = RnetIdentity::from_seed(rseed);
        let rsig = rid.sign(b"rnet-v1:name:sth-witness", &r_body).unwrap();
        rogue_replaced_sth1.witness_sigs.push(WitnessSignature {
            witness_pub: rid.ed25519_pub(),
            signature: rsig,
        });
    }
    dht_check
        .store_sth(rogue_replaced_sth1, vec![])
        .unwrap();
    let (preserved_sth1, _) = dht_check.fetch_sth(&zone_key, None).unwrap();
    preserved_sth1
        .verify_with_quorum(&zone_key, &rogue_policy)
        .expect("trusted witness quorum signatures must never be erased by rogue witness replacement");

    // Sending same valid STH with empty log_leaves must NOT wipe stored log_leaves!
    dht_check.store_sth(h_sth1.clone(), vec![]).unwrap();
    let h_leaves_v2 = vec![h_sth1.log_leaf_hash(), h_sth2.log_leaf_hash()];
    dht_check.store_sth(h_sth2.clone(), h_leaves_v2).unwrap();
    let (stored_sth, stored_cp) = dht_check.fetch_sth(&zone_key, Some(1)).unwrap();
    assert_eq!(stored_sth.tree_version, 2);
    assert!(stored_cp.is_some(), "log_leaves must remain intact to build consistency proofs");

    // Same-version epoch_salt equivocation caught by store_sth!
    let mut diff_salt_sth2 = h_sth2.clone();
    diff_salt_sth2.epoch_salt = [0xEE; 32];
    let diff_salt_leaf = diff_salt_sth2.log_leaf_hash();
    let mut diff_log = SthLog::new();
    diff_log.append(h_sth1.log_leaf_hash());
    diff_salt_sth2.log_root = diff_log.append(diff_salt_leaf);
    diff_salt_sth2.log_tip_proof = diff_log.prove_tip_inclusion().unwrap();
    diff_salt_sth2.witness_sigs.clear();
    let ds_body = diff_salt_sth2.canonical_body().unwrap();
    diff_salt_sth2.zone_signature = malicious_zone_id
        .sign(b"rnet-v1:name:sth-zone", &ds_body)
        .unwrap();
    assert_eq!(
        dht_check.store_sth(diff_salt_sth2, vec![]),
        Err(NameError::EquivocationDetected)
    );

    // Cross-version split-view on UNPINNED resolver: Peer 0 holds honest v1, Peer 1 holds forked v2!
    let (mut split_cluster, split_ids) = make_honest_cluster(860, 4, DhtConfig::default(), now);
    split_cluster
        .get_node_mut(&split_ids[0])
        .unwrap()
        .store_sth(h_sth1.clone(), vec![h_sth1.log_leaf_hash()])
        .unwrap();
    split_cluster
        .get_node_mut(&split_ids[1])
        .unwrap()
        .store_sth(
            f_sth2.clone(),
            vec![f_sth1.log_leaf_hash(), f_sth2.log_leaf_hash()],
        )
        .unwrap();
    let mut unpinned_resolver = SovereignResolver::new(split_cluster, split_ids[2]).unwrap();
    unpinned_resolver
        .add_petname("splitbank", zone_key, rogue_policy.clone())
        .unwrap();
    assert_eq!(
        unpinned_resolver.resolve("bank.splitbank", now + 10),
        Err(NameError::EquivocationDetected)
    );

    // High-signal error preservation: expired honest box + trailing poison box -> RecordExpired (NOT AuthenticationFailed)!
    let (mut exp_cluster, exp_ids) = make_honest_cluster(870, 6, DhtConfig::default(), now);
    let (mut exp_w, exp_pol) = make_witnesses(880, 3, 2);
    let mut exp_zone = ZoneAuthority::from_identity_with_salt(RnetIdentity::from_seed(885), [0xC1; 32]);
    exp_zone
        .upsert_endpoint(
            "stale",
            alice_target.ed25519_pub(),
            alice_target.x25519_pub(),
            AsId(65001),
            None,
            vec![],
            now - 100,
            now + 50,
        )
        .unwrap();
    let (exp_sth, _) = exp_zone
        .publish_to_cluster(&mut exp_cluster, exp_ids[0], &mut exp_w, &exp_pol, now)
        .unwrap();
    let exp_sk = derive_storage_key(&exp_zone.zone_key(), &exp_sth.epoch_salt, "stale");
    // Store a poison box from another peer on the same storage_key
    let poison_exp = EncryptedRecordBox {
        storage_key: exp_sk,
        version: 99,
        box_salt: [0x11; 16],
        nonce: [0x22; 12],
        ciphertext: vec![0x33; 64],
    };
    let _ = exp_cluster.put_blinded(exp_ids[2], poison_exp, now);
    let mut exp_res = SovereignResolver::new(exp_cluster, exp_ids[3]).unwrap();
    exp_res
        .add_petname("expcorp", exp_zone.zone_key(), exp_pol)
        .unwrap();
    assert_eq!(
        exp_res.resolve("stale.expcorp", now + 51),
        Err(NameError::RecordExpired)
    );
}

// =========================================================================
// SEC-NAME-04: DHT Sybil / Eclipse Poisoning & Signed Challenge Immunity
// =========================================================================

#[test]
fn sec_name_04_dht_sybil_eclipse_flood_and_challenge_auth_immunity() {
    let now = 4_000_000u64;

    // 1. Forged NodeId != H(ed25519_pub) rejected immediately
    let honest_id = RnetIdentity::from_seed(1001);
    let mut forged_peer = PeerInfo::from_identity(&honest_id, AsId(1), 1, "10.0.0.1:19000").unwrap();
    forged_peer.node_id = NodeId::from_bytes([0xFF; 32]); // forged close to target!
    assert_eq!(forged_peer.verify_identity(), Err(NameError::PeerRejected));

    // 2. Signed RPC challenge: invalid sig, wrong op, expiry, and single-use replay rejected
    let cfg = DhtConfig {
        k: 4,
        max_peers_per_as_per_bucket: 2,
        max_peers_per_subnet_per_bucket: 2,
        max_peers_per_as_total: 4,
        max_peers_per_subnet_total: 4,
        disjoint_paths: 3,
        replication_factor: 6,
        ..DhtConfig::default()
    };
    let mut host = DhtNode::new(
        RnetIdentity::from_seed(1002),
        AsId(10),
        10,
        "10.0.10.1:19000",
        cfg.clone(),
    )
    .unwrap();
    let peer_node = DhtNode::new(
        RnetIdentity::from_seed(1003),
        AsId(11),
        11,
        "10.0.11.1:19000",
        cfg.clone(),
    )
    .unwrap();

    // Tampered challenge signature rejected
    let ch1 = host
        .issue_challenge(peer_node.node_id(), RpcOpTag::JoinBucket, now)
        .unwrap();
    let mut bad_resp = peer_node.answer_challenge(&ch1).unwrap();
    bad_resp.signature[0] ^= 0x01;
    assert_eq!(
        host.admit_peer_with_challenge(&bad_resp, now, |_| true),
        Err(NameError::PeerRejected)
    );

    // Cross-op replay rejected (Ping challenge used for JoinBucket)
    let ch_ping = host
        .issue_challenge(peer_node.node_id(), RpcOpTag::Ping, now)
        .unwrap();
    let ping_resp = peer_node.answer_challenge(&ch_ping).unwrap();
    assert_eq!(
        host.admit_peer_with_challenge(&ping_resp, now, |_| true),
        Err(NameError::PeerRejected)
    );

    // Expired challenge rejected
    let ch_exp = host
        .issue_challenge(peer_node.node_id(), RpcOpTag::JoinBucket, now)
        .unwrap();
    let exp_resp = peer_node.answer_challenge(&ch_exp).unwrap();
    assert_eq!(
        host.admit_peer_with_challenge(&exp_resp, now + CHALLENGE_TTL_SECS + 1, |_| true),
        Err(NameError::PeerRejected)
    );

    // Valid challenge works ONCE; verbatim replay rejected!
    let ch_ok = host
        .issue_challenge(peer_node.node_id(), RpcOpTag::JoinBucket, now)
        .unwrap();
    let ok_resp = peer_node.answer_challenge(&ch_ok).unwrap();
    assert_eq!(
        host.admit_peer_with_challenge(&ok_resp, now, |_| true).unwrap(),
        BucketInsertResult::Inserted
    );
    assert_eq!(
        host.admit_peer_with_challenge(&ok_resp, now, |_| true),
        Err(NameError::PeerRejected)
    );

    // [FINDING-NAME-3] Tampering PeerInfo metadata (locator / as_id / subnet) or Store/FindValue payload rejected!
    let ch_meta = host
        .issue_challenge(peer_node.node_id(), RpcOpTag::JoinBucket, now)
        .unwrap();
    let mut tampered_loc = peer_node.answer_challenge(&ch_meta).unwrap();
    tampered_loc.peer.locator = "6.6.6.6:9999".to_string();
    assert_eq!(
        host.admit_peer_with_challenge(&tampered_loc, now, |_| true),
        Err(NameError::PeerRejected)
    );
    let ch_as = host
        .issue_challenge(peer_node.node_id(), RpcOpTag::JoinBucket, now)
        .unwrap();
    let mut tampered_as = peer_node.answer_challenge(&ch_as).unwrap();
    tampered_as.peer.as_id = AsId(66666);
    assert_eq!(
        host.admit_peer_with_challenge(&tampered_as, now, |_| true),
        Err(NameError::PeerRejected)
    );
    // Store payload swap (on-path MITM swaps honest box for version=u64::MAX garbage) rejected!
    let legit_sk = [0x42; 32];
    let legit_box = EncryptedRecordBox {
        storage_key: legit_sk,
        version: 1,
        box_salt: [0x11; 16],
        nonce: [0x22; 12],
        ciphertext: vec![0x33; 48],
    };
    let swapped_box = EncryptedRecordBox {
        storage_key: legit_sk,
        version: u64::MAX,
        box_salt: [0x99; 16],
        nonce: [0x88; 12],
        ciphertext: vec![0x77; 48],
    };
    let ch_store = host
        .issue_challenge(peer_node.node_id(), RpcOpTag::Store, now)
        .unwrap();
    let legit_digest = rpc_payload_digest_store(&legit_sk, &legit_box).unwrap();
    let store_auth = peer_node
        .answer_challenge_with_payload(&ch_store, legit_digest)
        .unwrap();
    assert_eq!(
        host.handle_store(&store_auth, legit_sk, swapped_box, now),
        Err(NameError::PeerRejected)
    );
    // FindValue storage_key mutation rejected!
    let ch_find = host
        .issue_challenge(peer_node.node_id(), RpcOpTag::FindValue, now)
        .unwrap();
    let find_auth = peer_node
        .answer_challenge_with_payload(&ch_find, rpc_payload_digest_find_value(&legit_sk))
        .unwrap();
    assert_eq!(
        host.handle_find_value(&find_auth, [0x99; 32], now),
        Err(NameError::PeerRejected)
    );
    // Per-peer pending challenge cap (`MAX_PENDING_CHALLENGES_PER_PEER`) enforced!
    let spam_peer = RnetIdentity::from_seed(1099).node_id();
    for _ in 0..MAX_PENDING_CHALLENGES_PER_PEER {
        host.issue_challenge(spam_peer, RpcOpTag::Ping, now).unwrap();
    }
    assert_eq!(
        host.issue_challenge(spam_peer, RpcOpTag::Ping, now),
        Err(NameError::CapacityExceeded)
    );
    // DhtConfig::validate rejects zero storage/diversity caps
    let mut bad_cfg = DhtConfig::default();
    bad_cfg.max_keys_per_as = 0;
    assert!(bad_cfg.validate().is_err());
    let mut bad_cfg2 = DhtConfig::default();
    bad_cfg2.max_peers_per_as_total = 0;
    assert!(bad_cfg2.validate().is_err());

    // 3. Per-AS / per-subnet diversity caps & ping-before-evict on a full k-bucket
    let mut bucket_cluster = DhtCluster::new(cfg.clone()).unwrap();
    let anchor_id = bucket_cluster.add_node(
        DhtNode::new(
            RnetIdentity::from_seed(2000),
            AsId(100),
            100,
            "10.1.0.1:19000",
            cfg.clone(),
        )
        .unwrap(),
    );

    // Find 4 honest peers falling into bucket 255 of `anchor_id` (different ASes & subnets)
    let mut honest_in_b255 = Vec::new();
    let mut seed = 2100u64;
    while honest_in_b255.len() < 4 {
        let id = RnetIdentity::from_seed(seed);
        seed += 1;
        if rnet_asm::kademlia_bucket_index(anchor_id.as_bytes(), id.node_id().as_bytes())
            == Some(255)
        {
            let i = honest_in_b255.len() as u32;
            let nid = bucket_cluster.add_node(
                DhtNode::new(
                    id,
                    AsId(200 + i),
                    200 + i,
                    format!("10.2.{i}.1:19000"),
                    cfg.clone(),
                )
                .unwrap(),
            );
            assert_eq!(
                bucket_cluster.introduce_peer(anchor_id, nid, now).unwrap(),
                BucketInsertResult::Inserted
            );
            honest_in_b255.push(nid);
        }
    }
    assert_eq!(
        bucket_cluster
            .get_node(&anchor_id)
            .unwrap()
            .routing_table()
            .bucket_len(255),
        4
    );

    // Flood 20 Sybils from 20 DIFFERENT ASes into bucket 255: live honest peers MUST NOT be evicted!
    let mut sybils_tested = 0usize;
    while sybils_tested < 20 {
        let id = RnetIdentity::from_seed(seed);
        seed += 1;
        if rnet_asm::kademlia_bucket_index(anchor_id.as_bytes(), id.node_id().as_bytes())
            == Some(255)
        {
            let sid = bucket_cluster.add_node(
                DhtNode::new(
                    id,
                    AsId(5000 + sybils_tested as u32),
                    5000 + sybils_tested as u32,
                    format!("198.51.100.{sybils_tested}:19000"),
                    cfg.clone(),
                )
                .unwrap(),
            );
            let res = bucket_cluster.introduce_peer(anchor_id, sid, now).unwrap();
            assert!(
                matches!(res, BucketInsertResult::RetainedLiveOldest(_)),
                "ping-before-evict must retain live honest peer, got {res:?}"
            );
            sybils_tested += 1;
        }
    }
    for &hid in &honest_in_b255 {
        assert!(bucket_cluster
            .get_node(&anchor_id)
            .unwrap()
            .routing_table()
            .contains(&hid));
    }

    // Also prove per-AS diversity cap on an empty bucket (bucket 254): 15 Sybils from 1 AS -> at most 2!
    let mut same_as_inserted = 0usize;
    let mut same_as_rejected = 0usize;
    let mut same_as_tried = 0usize;
    while same_as_tried < 15 {
        let id = RnetIdentity::from_seed(seed);
        seed += 1;
        if rnet_asm::kademlia_bucket_index(anchor_id.as_bytes(), id.node_id().as_bytes())
            == Some(254)
        {
            let sid = bucket_cluster.add_node(
                DhtNode::new(
                    id,
                    AsId(66666),
                    0xC633_6400,
                    format!("198.51.100.{same_as_tried}:19001"),
                    cfg.clone(),
                )
                .unwrap(),
            );
            match bucket_cluster.introduce_peer(anchor_id, sid, now).unwrap() {
                BucketInsertResult::Inserted => same_as_inserted += 1,
                BucketInsertResult::RejectedDiversity => same_as_rejected += 1,
                other => panic!("unexpected result: {other:?}"),
            }
            same_as_tried += 1;
        }
    }
    assert_eq!(same_as_inserted, cfg.max_peers_per_as_per_bucket);
    assert_eq!(same_as_rejected, 15 - cfg.max_peers_per_as_per_bucket);

    // Take 1 honest peer Offline -> ping-before-evict detects dead peer and cleanly replaces ONLY it!
    let dead_honest = honest_in_b255[0];
    bucket_cluster
        .get_node_mut(&dead_honest)
        .unwrap()
        .set_behavior(DhtNodeBehavior::Offline);
    loop {
        let id = RnetIdentity::from_seed(seed);
        seed += 1;
        if rnet_asm::kademlia_bucket_index(anchor_id.as_bytes(), id.node_id().as_bytes())
            == Some(255)
        {
            let rep = bucket_cluster.add_node(
                DhtNode::new(id, AsId(9001), 9001, "10.9.0.1:19000", cfg.clone()).unwrap(),
            );
            let res = bucket_cluster.introduce_peer(anchor_id, rep, now).unwrap();
            assert_eq!(res, BucketInsertResult::EvictedDeadOldest(dead_honest));
            break;
        }
    }

    // 4. Full Eclipse + Poisoning Attack against Disjoint Lookups in a 16-Honest + 40-Sybil Cluster!
    let full_cfg = DhtConfig {
        k: 8,
        max_peers_per_as_per_bucket: 2,
        max_peers_per_subnet_per_bucket: 2,
        max_peers_per_as_total: 4,
        max_peers_per_subnet_total: 4,
        disjoint_paths: 3,
        replication_factor: 8,
        ..DhtConfig::default()
    };
    let (mut cluster, honest_ids) = make_honest_cluster(3000, 16, full_cfg.clone(), now);
    let (mut witnesses, policy) = make_witnesses(3500, 5, 3);

    let mut zone = ZoneAuthority::from_identity_with_salt(RnetIdentity::from_seed(3600), [0x55; 32]);
    let target = RnetIdentity::from_seed(3601);
    zone.upsert_endpoint(
        "critical",
        target.ed25519_pub(),
        target.x25519_pub(),
        AsId(65432),
        Some("198.51.100.20:19044".to_string()),
        vec!["core".to_string()],
        now - 60,
        now + 3600,
    )
    .unwrap();

    let (sth, _) = zone
        .publish_to_cluster(&mut cluster, honest_ids[0], &mut witnesses, &policy, now)
        .unwrap();
    let target_storage_key = derive_storage_key(&zone.zone_key(), &sth.epoch_salt, "critical");

    // Mine 40 Sybil nodes (half Blackhole, half PoisonBoxes) prioritizing nodes XOR-close to target_storage_key!
    let mut sybil_candidates: Vec<(RnetIdentity, u32)> = Vec::new();
    for s in 4000..4400u64 {
        let id = RnetIdentity::from_seed(s);
        let cpl = rnet_asm::common_prefix_len_32(&target_storage_key, id.node_id().as_bytes());
        sybil_candidates.push((id, cpl));
    }
    sybil_candidates.sort_by(|a, b| b.1.cmp(&a.1)); // closest XOR distance first!

    let mut sybil_ids = Vec::new();
    for (idx, (id, _)) in sybil_candidates.into_iter().take(40).enumerate() {
        let mut snode = DhtNode::new(
            id,
            AsId(66600 + (idx as u32 % 3)), // Sybil attacker controls 3 ASes
            0xCB00_7100 + (idx as u32 % 3),
            format!("203.0.113.{idx}:19000"),
            full_cfg.clone(),
        )
        .unwrap();
        snode.set_behavior(if idx % 2 == 0 {
            DhtNodeBehavior::Blackhole
        } else {
            DhtNodeBehavior::PoisonBoxes
        });
        let sid = cluster.add_node(snode);
        sybil_ids.push(sid);
    }

    // Sybils aggressively try to flood EVERY honest node's routing table AND poison target_storage_key!
    let requester = honest_ids[15];
    for &hid in &honest_ids {
        for &sid in &sybil_ids {
            let _ = cluster.introduce_peer(hid, sid, now);
        }
    }
    // Sybils also attempt to store garbage version=u64::MAX boxes at target_storage_key!
    let poison_box = EncryptedRecordBox {
        storage_key: target_storage_key,
        version: u64::MAX,
        box_salt: [0x99; 16],
        nonce: [0x88; 12],
        ciphertext: vec![0x77; 80],
    };
    for &sid in sybil_ids.iter().take(6) {
        let _ = cluster.put_blinded(sid, poison_box.clone(), now);
    }

    // Verify per-AS diversity cap held on requester's routing table!
    let req_rt = cluster.get_node(&requester).unwrap().routing_table();
    for sybil_as in [AsId(66600), AsId(66601), AsId(66602)] {
        assert!(
            req_rt.count_by_as_total(sybil_as) <= full_cfg.max_peers_per_as_total,
            "Sybil AS exceeded global routing table diversity cap!"
        );
    }

    // Verify per-AS storage key cap blocks storage exhaustion flood on honest DHT node!
    let mut small_store_cfg = DhtConfig::default();
    small_store_cfg.max_keys_per_as = 3;
    let mut victim = DhtNode::new(
        RnetIdentity::from_seed(4900),
        AsId(70000),
        70000,
        "10.70.0.1:19000",
        small_store_cfg.clone(),
    )
    .unwrap();
    let flooder = DhtNode::new(
        RnetIdentity::from_seed(4901),
        AsId(70001),
        70001,
        "10.70.1.1:19000",
        small_store_cfg.clone(),
    )
    .unwrap();
    let honest_pub = DhtNode::new(
        RnetIdentity::from_seed(4902),
        AsId(70002),
        70002,
        "10.70.2.1:19000",
        small_store_cfg,
    )
    .unwrap();
    for i in 0..5u8 {
        let sk = [i + 1; 32];
        let b = EncryptedRecordBox {
            storage_key: sk,
            version: 1,
            box_salt: [0x11; 16],
            nonce: [0x22; 12],
            ciphertext: vec![0x33; 32],
        };
        let ch = victim
            .issue_challenge(flooder.node_id(), RpcOpTag::Store, now)
            .unwrap();
        let digest = rpc_payload_digest_store(&sk, &b).unwrap();
        let auth = flooder.answer_challenge_with_payload(&ch, digest).unwrap();
        let res = victim.handle_store(&auth, sk, b, now);
        if i < 3 {
            res.unwrap();
        } else {
            assert_eq!(res, Err(NameError::CapacityExceeded));
        }
    }
    // Honest publisher from a different AS still stores cleanly!
    let honest_sk = [0xFE; 32];
    let honest_box = EncryptedRecordBox {
        storage_key: honest_sk,
        version: 1,
        box_salt: [0x44; 16],
        nonce: [0x55; 12],
        ciphertext: vec![0x66; 32],
    };
    let hch = victim
        .issue_challenge(honest_pub.node_id(), RpcOpTag::Store, now)
        .unwrap();
    let hdigest = rpc_payload_digest_store(&honest_sk, &honest_box).unwrap();
    let hauth = honest_pub
        .answer_challenge_with_payload(&hch, hdigest)
        .unwrap();
    victim.handle_store(&hauth, honest_sk, honest_box, now).unwrap();

    // Disjoint lookup MUST bypass blackholes, reject all poisoned boxes, and resolve authentically!
    let lookup_check = cluster
        .get_blinded_disjoint(requester, target_storage_key, now)
        .unwrap();
    assert!(
        lookup_check.paths_executed >= 2,
        "expected >= 2 disjoint lookup paths, ran {}",
        lookup_check.paths_executed
    );

    let mut resolver = SovereignResolver::new(cluster, requester).unwrap();
    resolver
        .add_petname("corp", zone.zone_key(), policy)
        .unwrap();
    let resolved = resolver.resolve("critical.corp", now).unwrap();
    assert_eq!(resolved.target_node, target.node_id());
    assert_eq!(resolved.target_as, AsId(65432));
    assert_eq!(resolved.ed25519_pub, target.ed25519_pub());
}

// =========================================================================
// SEC-NAME-05: Legacy :53 Disabled By Default, RFC 1035 Parser DoS & Anti-Amplification
// =========================================================================

struct StaticTestResolver {
    record: ResolvedRecord,
}

impl NameResolver for StaticTestResolver {
    type Error = NameError;

    fn resolve(&mut self, name: &str, _now_unix: u64) -> Result<ResolvedRecord, Self::Error> {
        if name.eq_ignore_ascii_case("edge.corp") {
            Ok(self.record.clone())
        } else {
            Err(NameError::NotFound)
        }
    }
}

#[test]
fn sec_name_05_legacy_dns_disabled_by_default_parser_dos_and_anti_amplification() {
    let target = RnetIdentity::from_seed(5001);
    let mut resolver = StaticTestResolver {
        record: ResolvedRecord {
            name: "edge.corp".to_string(),
            target_node: target.node_id(),
            target_as: AsId(65001),
            ed25519_pub: target.ed25519_pub(),
            x25519_pub: target.x25519_pub(),
            locator_hint: Some("198.51.100.20:19001".to_string()),
            valid_until_unix: 9_999_999,
            epoch: Epoch(1),
        },
    };
    let now = 5_000_000u64;

    // 1. DISABLED BY DEFAULT (`enabled: false`)
    let mut stub = LegacyDnsStub::default();
    assert!(!stub.is_enabled());
    let valid_q = build_dns_query(0x1234, "edge.corp", QTYPE_A).unwrap();
    assert_eq!(
        stub.handle_udp_query(&mut resolver, &valid_q, now),
        Err(NameError::LegacyDisabled)
    );
    assert_eq!(
        stub.handle_doh_query(&mut resolver, &valid_q, now),
        Err(NameError::LegacyDisabled)
    );

    // 2. STRICT ZERO-PANIC RFC 1035 PARSER EXPLOIT BATTERY
    // 2a. Self-loop compression pointer `0xC0 0x0C` at offset 12
    let mut self_loop = vec![
        0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    self_loop.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        parse_dns_message(&self_loop),
        Err(DnsParseError::CompressionLoopOrForwardPointer)
    );

    // 2b. Mutual 2-pointer ping-pong loop (`12 -> 14`, `14 -> 12`)
    let mut mutual_loop = vec![
        0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    mutual_loop.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        parse_dns_message(&mutual_loop),
        Err(DnsParseError::CompressionLoopOrForwardPointer)
    );

    // 2c. Out-of-bounds pointer `0xC0 0xFF`
    let mut oob_ptr = vec![
        0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    oob_ptr.extend_from_slice(&[0xC0, 0xFF, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        parse_dns_message(&oob_ptr),
        Err(DnsParseError::OutOfBoundsPointer)
    );

    // 2d. Header pointer `0xC0 0x00`
    let mut hdr_ptr = vec![
        0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    hdr_ptr.extend_from_slice(&[0xC0, 0x00, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        parse_dns_message(&hdr_ptr),
        Err(DnsParseError::HeaderPointer)
    );

    // 2e. `QDCOUNT = 65535` flood (must fail in O(1) before allocation!)
    let qd_flood = [
        0xAB, 0xCD, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        parse_dns_message(&qd_flood),
        Err(DnsParseError::ExcessiveQuestions)
    );

    // 2f. `ANCOUNT = 65535` flood
    let an_flood = [
        0xAB, 0xCD, 0x81, 0x80, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        parse_dns_message(&an_flood),
        Err(DnsParseError::ExcessiveRecords)
    );

    // 2g. Label > 63B (0x40 / 0x80 reserved length bits)
    let mut big_label = vec![
        0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 64,
    ];
    big_label.extend_from_slice(&[b'a'; 64]);
    big_label.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert_eq!(
        parse_dns_message(&big_label),
        Err(DnsParseError::ReservedOrOversizedLabel)
    );

    // 2h. Name > 255B (five 60-byte labels = 306 wire octets)
    let mut long_name = vec![
        0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for _ in 0..5 {
        long_name.push(60);
        long_name.extend_from_slice(&[b'x'; 60]);
    }
    long_name.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert_eq!(
        parse_dns_message(&long_name),
        Err(DnsParseError::NameTooLong)
    );

    // 2i. Truncated RR / unchecked `RDLENGTH = 65535`
    let mut bad_rdlen = vec![
        0x11, 0x22, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    bad_rdlen.extend_from_slice(&[
        4, b'e', b'd', b'g', b'e', 0, // name
        0x00, 0x01, // TYPE A
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3C, // TTL
        0xFF, 0xFF, // RDLENGTH = 65535 (only 2 bytes follow!)
        0x7F, 0x00,
    ]);
    assert_eq!(
        parse_dns_message(&bad_rdlen),
        Err(DnsParseError::InvalidRdlength)
    );

    // 2j. Truncated 0..11B packets + deterministic fuzz corpus -> ZERO panics/hangs!
    for len in 0..12 {
        assert_eq!(parse_dns_message(&vec![0u8; len]), Err(DnsParseError::Truncated));
    }
    let mut rng_state = 0xDEAD_BEEF_CAFE_BABEu64;
    for case in 0..500usize {
        let sz = (case * 17) % 300;
        let mut pkt = vec![0u8; sz];
        for b in &mut pkt {
            rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (rng_state >> 56) as u8;
        }
        let _ = parse_dns_message(&pkt); // Must never panic or hang!
    }

    // 3. OPT-IN OPERATION & UDP ANTI-AMPLIFICATION (`TC=1`)
    stub.enable();
    assert!(stub.is_enabled());

    // 3a. Valid UDP A query resolves cleanly to 198.51.100.20
    let resp_a = stub.handle_udp_query(&mut resolver, &valid_q, now).unwrap();
    let parsed_a = parse_dns_message(&resp_a).unwrap();
    assert!(parsed_a.header.is_response());
    assert!(!parsed_a.header.is_truncated());
    assert_eq!(parsed_a.header.rcode(), RCODE_NOERROR);
    assert_eq!(parsed_a.answers.len(), 1);
    assert_eq!(parsed_a.answers[0].rdata, vec![198, 51, 100, 20]);
    assert!(resp_a.len() <= 512);

    // 3b. UDP `ANY` amplification query -> `TC=1`, 0 answers, `resp.len() <= query.len()`!
    let any_q = build_dns_query(0x5566, "edge.corp", QTYPE_ANY).unwrap();
    let any_resp = stub.handle_udp_query(&mut resolver, &any_q, now).unwrap();
    let parsed_any = parse_dns_message(&any_resp).unwrap();
    assert!(parsed_any.header.is_truncated(), "ANY query over UDP must set TC=1");
    assert_eq!(parsed_any.answers.len(), 0);
    assert!(
        any_resp.len() <= any_q.len(),
        "ANY amplification violation: resp {} > query {}",
        any_resp.len(),
        any_q.len()
    );

    // 3c. Large TXT answer over UDP triggers `TC=1` anti-amplification cap!
    let txt_q = build_dns_query(0x7788, "edge.corp", QTYPE_TXT).unwrap();
    let txt_udp_resp = stub.handle_udp_query(&mut resolver, &txt_q, now).unwrap();
    let parsed_txt_udp = parse_dns_message(&txt_udp_resp).unwrap();
    assert!(
        parsed_txt_udp.header.is_truncated(),
        "oversized TXT answer over UDP must set TC=1"
    );
    assert!(txt_udp_resp.len() <= txt_q.len() * stub.config().max_udp_amplification_ratio);
    assert!(txt_udp_resp.len() <= stub.config().max_udp_response_bytes);

    // 3c-2. EDNS0 OPT=4096 amplification probe over UDP still enforces strict cap & TC=1!
    let mut edns_txt_q = txt_q.clone();
    edns_txt_q[10] = 0x00;
    edns_txt_q[11] = 0x01; // ARCOUNT = 1
    edns_txt_q.extend_from_slice(&[
        0x00,       // root owner name
        0x00, 0x29, // TYPE OPT (41)
        0x10, 0x00, // attacker-claimed UDP payload size = 4096!
        0x00, 0x00, 0x00, 0x00, // extended RCODE + flags
        0x00, 0x00, // RDLENGTH = 0
    ]);
    let edns_resp = stub.handle_udp_query(&mut resolver, &edns_txt_q, now).unwrap();
    let parsed_edns = parse_dns_message(&edns_resp).unwrap();
    assert!(parsed_edns.header.is_truncated());
    assert!(edns_resp.len() <= edns_txt_q.len() * stub.config().max_udp_amplification_ratio);
    assert!(edns_resp.len() <= 512);

    // 3c-3. Trailing garbage bytes rejected by strict RFC 1035 parser
    let mut trailing_q = valid_q.clone();
    trailing_q.push(0x00);
    assert_eq!(
        parse_dns_message(&trailing_q),
        Err(DnsParseError::TrailingBytes)
    );

    // 3d. Same TXT query over DoH delivers full authenticated TXT answer without UDP TC truncation
    let txt_doh_resp = stub.handle_doh_query(&mut resolver, &txt_q, now).unwrap();
    let parsed_txt_doh = parse_dns_message(&txt_doh_resp).unwrap();
    assert!(!parsed_txt_doh.header.is_truncated());
    assert_eq!(parsed_txt_doh.answers.len(), 1);
    assert!(contains_subslice(&parsed_txt_doh.answers[0].rdata, b"v=rnet1"));

    // 3e. Unknown name returns non-oracle NXDOMAIN bounded <= query.len()
    let unk_q = build_dns_query(0x99AA, "missing.corp", QTYPE_A).unwrap();
    let unk_resp = stub.handle_udp_query(&mut resolver, &unk_q, now).unwrap();
    let parsed_unk = parse_dns_message(&unk_resp).unwrap();
    assert_eq!(parsed_unk.header.rcode(), RCODE_NXDOMAIN);
    assert_eq!(parsed_unk.answers.len(), 0);
    assert!(unk_resp.len() <= unk_q.len());

    // 3f. Malicious packets passed to enabled stub return clean Err, 0 panics
    assert!(stub.handle_udp_query(&mut resolver, &self_loop, now).is_err());
    assert!(stub.handle_udp_query(&mut resolver, &oob_ptr, now).is_err());
    assert!(stub.handle_udp_query(&mut resolver, &qd_flood, now).is_err());

    // 3g. [FINDING-NAME-4] Embedded-dot label confusion, non-zero OPCODE/ANCOUNT/NSCOUNT, and TTL expiry clamping!
    let mut embedded_dot = vec![
        0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    embedded_dot.extend_from_slice(&[9, b'e', b'd', b'g', b'e', b'.', b'c', b'o', b'r', b'p', 0, 0, 1, 0, 1]);
    assert_eq!(
        parse_dns_message(&embedded_dot),
        Err(DnsParseError::InvalidLabelBytes)
    );
    assert!(stub.handle_udp_query(&mut resolver, &embedded_dot, now).is_err());

    // Non-zero OPCODE (e.g. UPDATE = 5 -> 0x2800) rejected on BOTH UDP and DoH
    let mut bad_opcode = valid_q.clone();
    bad_opcode[2] |= 0x28;
    assert!(stub.handle_udp_query(&mut resolver, &bad_opcode, now).is_err());
    assert!(stub.handle_doh_query(&mut resolver, &bad_opcode, now).is_err());

    // Non-zero ANCOUNT in query rejected on BOTH UDP and DoH
    let mut bad_ancount = valid_q.clone();
    bad_ancount[7] = 1; // ANCOUNT = 1
    bad_ancount.extend_from_slice(&[
        0xC0, 0x0C, // name ptr
        0x00, 0x01, // A
        0x00, 0x01, // IN
        0x00, 0x00, 0x00, 0x0A, // TTL
        0x00, 0x04, // RDLENGTH = 4
        1, 2, 3, 4,
    ]);
    assert!(stub.handle_udp_query(&mut resolver, &bad_ancount, now).is_err());
    assert!(stub.handle_doh_query(&mut resolver, &bad_ancount, now).is_err());

    // TTL clamped strictly to `min(default_ttl_secs, valid_until_unix - now_unix)`!
    let mut short_lived = StaticTestResolver {
        record: ResolvedRecord {
            name: "edge.corp".to_string(),
            target_node: target.node_id(),
            target_as: AsId(65001),
            ed25519_pub: target.ed25519_pub(),
            x25519_pub: target.x25519_pub(),
            locator_hint: Some("198.51.100.20:19001".to_string()),
            valid_until_unix: now + 15, // only 15s left (< default 60s TTL!)
            epoch: Epoch(1),
        },
    };
    let clamped_resp = stub.handle_udp_query(&mut short_lived, &valid_q, now).unwrap();
    let parsed_clamped = parse_dns_message(&clamped_resp).unwrap();
    assert_eq!(parsed_clamped.answers.len(), 1);
    assert_eq!(parsed_clamped.answers[0].ttl, 15);
}

// =========================================================================
// End-to-End Multi-Hop Subzone Delegation, Apex & Self-Certifying zk- Anchor
// =========================================================================

#[test]
fn end_to_end_multi_hop_delegation_apex_and_wire_bounds() {
    let now = 6_000_000u64;
    let (mut cluster, node_ids) = make_honest_cluster(6000, 10, DhtConfig::default(), now);
    let (mut witnesses, policy) = make_witnesses(6100, 3, 2);

    // Three-level zero-CA cryptographic delegation: corp -> eu -> edge -> node01
    let mut root_zone = ZoneAuthority::from_identity_with_salt(RnetIdentity::from_seed(6200), [0x10; 32]);
    let mut eu_zone = ZoneAuthority::from_identity_with_salt(RnetIdentity::from_seed(6201), [0x20; 32]);
    let mut edge_zone = ZoneAuthority::from_identity_with_salt(RnetIdentity::from_seed(6202), [0x30; 32]);

    let apex_target = RnetIdentity::from_seed(6210);
    let leaf_target = RnetIdentity::from_seed(6211);

    root_zone
        .upsert_endpoint(
            APEX_LABEL,
            apex_target.ed25519_pub(),
            apex_target.x25519_pub(),
            AsId(65000),
            Some("192.0.2.10:19000".to_string()),
            vec!["root-apex".to_string()],
            now - 10,
            now + 3600,
        )
        .unwrap();
    root_zone
        .upsert_delegation("eu", eu_zone.zone_key(), Some(&policy), now - 10, now + 3600)
        .unwrap();
    eu_zone
        .upsert_delegation("edge", edge_zone.zone_key(), Some(&policy), now - 10, now + 3600)
        .unwrap();
    edge_zone
        .upsert_endpoint(
            "node01",
            leaf_target.ed25519_pub(),
            leaf_target.x25519_pub(),
            AsId(65042),
            Some("198.51.100.20:19042".to_string()),
            vec!["aegis-edge".to_string()],
            now - 10,
            now + 3600,
        )
        .unwrap();

    root_zone
        .publish_to_cluster(&mut cluster, node_ids[0], &mut witnesses, &policy, now)
        .unwrap();
    eu_zone
        .publish_to_cluster(&mut cluster, node_ids[1], &mut witnesses, &policy, now)
        .unwrap();
    edge_zone
        .publish_to_cluster(&mut cluster, node_ids[2], &mut witnesses, &policy, now)
        .unwrap();

    let mut resolver = SovereignResolver::new(cluster, node_ids[3]).unwrap();
    resolver
        .add_petname("corp", root_zone.zone_key(), policy.clone())
        .unwrap();
    resolver.set_default_witness_policy(policy.clone());

    // Resolve via generic `rnet_core::traits::NameResolver` trait!
    fn resolve_via_trait<R: NameResolver>(
        r: &mut R,
        name: &str,
        now: u64,
    ) -> Result<ResolvedRecord, R::Error> {
        r.resolve(name, now)
    }

    // 1. Multi-hop delegated resolution (case-insensitive + trailing dot normalization!)
    let rec = resolve_via_trait(&mut resolver, "Node01.Edge.EU.Corp.", now).unwrap();
    assert_eq!(rec.name, "node01.edge.eu.corp");
    assert_eq!(rec.target_node, leaf_target.node_id());
    assert_eq!(rec.target_as, AsId(65042));
    assert_eq!(rec.locator_hint.as_deref(), Some("198.51.100.20:19042"));

    // 2. Direct petname apex resolution
    let apex = resolve_via_trait(&mut resolver, "corp", now).unwrap();
    assert_eq!(apex.target_node, apex_target.node_id());

    // 3. Direct self-certifying `zk-<64-hex>` root anchor resolution (zero petname required!)
    let direct_name = format!("node01.{}", edge_zone.zone_key());
    let direct = resolve_via_trait(&mut resolver, &direct_name, now).unwrap();
    assert_eq!(direct.target_node, leaf_target.node_id());

    // 4. Adding a second sibling label refreshes unchanged label's SMT proof cleanly on DHT!
    let sibling_target = RnetIdentity::from_seed(6212);
    edge_zone
        .upsert_endpoint(
            "node02",
            sibling_target.ed25519_pub(),
            sibling_target.x25519_pub(),
            AsId(65043),
            Some("198.51.100.20:19043".to_string()),
            vec!["aegis-edge-2".to_string()],
            now - 10,
            now + 3600,
        )
        .unwrap();
    edge_zone
        .publish_to_cluster(
            resolver.cluster_mut(),
            node_ids[2],
            &mut witnesses,
            &policy,
            now + 5,
        )
        .unwrap();
    let rec_after_update = resolve_via_trait(&mut resolver, "node01.edge.eu.corp", now + 5).unwrap();
    assert_eq!(rec_after_update.target_node, leaf_target.node_id());
    let rec_sibling = resolve_via_trait(&mut resolver, "node02.edge.eu.corp", now + 5).unwrap();
    assert_eq!(rec_sibling.target_node, sibling_target.node_id());

    // 5. Duplicate witness key inside DelegationRecord rejected fail-closed
    let dup_wk = policy.witnesses[0];
    let bad_del = DelegationRecord {
        label_hash: hash_label(&root_zone.zone_key(), "dup"),
        child_zone: eu_zone.zone_key(),
        child_witnesses: vec![dup_wk, dup_wk, policy.witnesses[1]],
        child_witness_threshold: 2,
        monotonic_version: 1,
        inception_unix: now,
        expiration_unix: now + 3600,
        epoch: Epoch(1),
    };
    assert!(bad_del.validate_semantics().is_err());

    // 6. Excessive delegation depth rejected fail-closed
    let deep = "a.b.c.d.e.f.g.h.i.j.k.corp";
    assert_eq!(
        resolver.resolve(deep, now),
        Err(NameError::DelegationDepthExceeded)
    );

    // 5. Wire decoder truncation / trailing-garbage / bad-magic immunity (`SEC-ALL-03`)
    let sth_bytes = root_zone.last_sth().unwrap().encode().unwrap();
    for cut in 0..sth_bytes.len() {
        assert!(SignedTreeHead::decode(&sth_bytes[..cut]).is_err());
    }
    let mut sth_extra = sth_bytes.clone();
    sth_extra.push(0x00);
    assert!(SignedTreeHead::decode(&sth_extra).is_err());

    let rpc_err_wire = DhtRpcMessage::Error {
        code: WireRpcErrorCode::Rejected,
    }
    .encode()
    .unwrap();
    assert_eq!(
        DhtRpcMessage::decode(&rpc_err_wire).unwrap(),
        DhtRpcMessage::Error {
            code: WireRpcErrorCode::Rejected
        }
    );
    assert!(DhtRpcMessage::decode(b"BAD!12345").is_err());
}
