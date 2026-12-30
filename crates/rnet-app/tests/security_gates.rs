//! Automated adversarial exploit/proof tests mapping 1:1 to every security gate
//! in `SEC-APP-01..04` and `SEC-ALL-03` for `rnet-app`.

#![forbid(unsafe_code)]

use rnet_app::{
    hash_internal, hash_leaf, hash_root, AegisBridgeAdapter, AegisHttpRequest, AppError, AppFrame,
    AppFramePayload, AppMsgType, AppRequestFrame, AppResponseFrame, AppStreamMux,
    CapabilityAuthority, CapabilityContext, CapabilityObjectServer, CapabilityToken, Caveat,
    IncrementalMerkleVerifier, MerkleChunkProof, MerkleManifest, MerkleObject, MethodMask,
    MuxConfig, RootGrantSpec, ServerConfig, APP_FRAME_HEADER_LEN, CAP_TOKEN_MAGIC,
    FLAG_END_STREAM, FLAG_HAS_MERKLE, HEADER_CALLER, HEADER_CAPABILITY, HEADER_MERKLE_ROOT,
    MAGIC_APP, MAX_CAVEAT_DEPTH, MAX_CONCURRENT_STREAMS, MAX_FRAME_LEN, MAX_HEADERS,
    MAX_HEADER_BYTES, MAX_NONCES_PER_HOLDER, MAX_NONCES_PER_TOKEN,
};
use rnet_core::magic::PROTOCOL_VERSION;
use rnet_core::{hmac_sha256_parts, AppRequest, AppService, NodeId, RnetIdentity, WireWriter};

fn session_hash(tag: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = tag.wrapping_add(i as u8).wrapping_mul(31);
    }
    b
}

/// Wire-level attacker helper: given a valid serialized `CapabilityToken`,
/// bypasses `CapabilityToken::attenuate()` and appends an arbitrary (e.g.,
/// widening / escalating) `Caveat` with a cryptographically valid chained
/// Macaroon HMAC-SHA256 tag!
///
/// Proves that `CapabilityVerifier::verify` independently enforces strict
/// monotonic narrowing even against an attacker who writes raw wire bytes.
fn attacker_forge_chained_caveat_wire(token: &CapabilityToken, evil_caveat: &Caveat) -> Vec<u8> {
    let raw = token.encode().expect("encode valid token");
    assert!(raw.len() > 32);
    let mac_offset = raw.len() - 32;
    let current_mac: [u8; 32] = raw[mac_offset..].try_into().unwrap();
    let old_count = token.caveat_depth();

    // Locate the u16 caveat_count field right before the encoded caveats.
    // Re-encode the body up to caveat_count cleanly by parsing prefix length:
    // magic(4) + ver(1) + root_ver(1) + token_id(16) + issuer(32) + audience(32)
    // + holder(32) + methods(2) + path_len(2) + path_bytes + not_before(8)
    // + expires_at(8) + session_binding(32) + root_sig(64) = 234 + path_len.
    let count_offset = 4 + 1 + 1 + 16 + 32 + 32 + 32 + 2 + 2 + token.root().path_prefix.len()
        + 8
        + 8
        + 32
        + 64;
    let parsed_count =
        u16::from_be_bytes([raw[count_offset], raw[count_offset + 1]]) as usize;
    assert_eq!(parsed_count, old_count);

    let evil_bytes = evil_caveat.encode().expect("encode evil caveat");
    let next_mac = hmac_sha256_parts(
        &current_mac,
        b"rnet-v1:app:cap-mac-caveat",
        &[&(old_count as u32).to_be_bytes(), &evil_bytes],
    );

    let mut out = Vec::with_capacity(raw.len() + 2 + evil_bytes.len());
    out.extend_from_slice(&raw[..count_offset]);
    out.extend_from_slice(&((old_count + 1) as u16).to_be_bytes());
    out.extend_from_slice(&raw[count_offset + 2..mac_offset]);
    out.extend_from_slice(&(evil_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(&evil_bytes);
    out.extend_from_slice(&next_mac);
    out
}

/// Wire-level attacker helper: strip the last caveat while keeping the final
/// Macaroon `mac_tag` (simulating a delegatee attempting to drop a restriction).
fn attacker_strip_last_caveat_wire(token: &CapabilityToken) -> Vec<u8> {
    assert!(token.caveat_depth() >= 1);
    let raw = token.encode().unwrap();
    let mac_offset = raw.len() - 32;
    let last_cav_len = token.caveats().last().unwrap().encode().unwrap().len();
    let count_offset = 4 + 1 + 1 + 16 + 32 + 32 + 32 + 2 + 2 + token.root().path_prefix.len()
        + 8
        + 8
        + 32
        + 64;
    let new_count = (token.caveat_depth() - 1) as u16;

    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&raw[..count_offset]);
    out.extend_from_slice(&new_count.to_be_bytes());
    out.extend_from_slice(&raw[count_offset + 2..mac_offset - (2 + last_cav_len)]);
    out.extend_from_slice(&raw[mac_offset..]);
    out
}

// =========================================================================
// SEC-APP-01: Capability Forgery & Monotonic Attenuation
// =========================================================================

#[test]
fn sec_app_01_forged_root_token_and_tampered_fields_rejected() {
    let svc_id = RnetIdentity::from_seed(101);
    let rogue_id = RnetIdentity::from_seed(999);
    let alice = RnetIdentity::from_seed(202);
    let sess_a = session_hash(0xA1);

    let mut auth = CapabilityAuthority::new(svc_id.clone());
    let rogue_auth = CapabilityAuthority::new(rogue_id);

    let spec = RootGrantSpec {
        audience: svc_id.node_id(),
        holder: alice.node_id(),
        allowed_methods: MethodMask::READ_ONLY,
        path_prefix: "/objects/team".to_string(),
        not_before: 1_000,
        expires_at: 2_000,
        session_binding_hash: sess_a,
    };

    // 1. Forged root minted by untrusted rogue Ed25519 key -> REJECTED.
    let forged = rogue_auth.mint(spec.clone()).unwrap();
    let ctx = CapabilityContext {
        holder: alice.node_id(),
        session_binding_hash: sess_a,
        method: MethodMask::GET,
        resource: "/objects/team/doc",
        now_unix: 1_500,
    };
    assert_eq!(auth.verify(&forged, &ctx), Err(AppError::CapabilityDenied));

    // 2. Authentic root succeeds.
    let valid = auth.mint(spec).unwrap();
    assert!(auth.verify(&valid, &ctx).is_ok());

    // 3. Flip 1 bit in Ed25519 root_sig -> REJECTED.
    let mut bad_sig_bytes = valid.encode().unwrap();
    let sig_idx = bad_sig_bytes.len() - 32 - 2 - 10; // inside 64B root_sig
    bad_sig_bytes[sig_idx] ^= 0x01;
    let bad_sig_tok = CapabilityToken::decode(&bad_sig_bytes).unwrap();
    assert_eq!(
        auth.verify(&bad_sig_tok, &ctx),
        Err(AppError::CapabilityDenied)
    );

    // 4. Flip 1 bit in Macaroon mac_tag -> REJECTED.
    let mut bad_mac_bytes = valid.encode().unwrap();
    let last = bad_mac_bytes.len() - 1;
    bad_mac_bytes[last] ^= 0x80;
    let bad_mac_tok = CapabilityToken::decode(&bad_mac_bytes).unwrap();
    assert_eq!(
        auth.verify(&bad_mac_tok, &ctx),
        Err(AppError::CapabilityDenied)
    );

    // 5. Tamper root allowed_methods bitmask (READ -> READ|PUT) on wire -> REJECTED.
    let mut bad_methods = valid.encode().unwrap();
    let methods_offset = 4 + 1 + 1 + 16 + 32 + 32 + 32;
    let escalated = MethodMask::READ_WRITE.bits().to_be_bytes();
    bad_methods[methods_offset] = escalated[0];
    bad_methods[methods_offset + 1] = escalated[1];
    let bad_methods_tok = CapabilityToken::decode(&bad_methods).unwrap();
    let put_ctx = CapabilityContext {
        method: MethodMask::PUT,
        ..ctx
    };
    assert_eq!(
        auth.verify(&bad_methods_tok, &put_ctx),
        Err(AppError::CapabilityDenied)
    );

    // 6. Revoked token -> REJECTED.
    auth.revoke_token(valid.root().token_id).unwrap();
    assert_eq!(auth.verify(&valid, &ctx), Err(AppError::CapabilityDenied));
}

#[test]
fn sec_app_01_monotonic_attenuation_escalation_strip_expiry_and_prefix_rejected() {
    let svc_id = RnetIdentity::from_seed(111);
    let alice = RnetIdentity::from_seed(222);
    let sess_a = session_hash(0xB2);

    let mut auth = CapabilityAuthority::new(svc_id.clone());
    let root = auth
        .mint(RootGrantSpec {
            audience: svc_id.node_id(),
            holder: alice.node_id(),
            allowed_methods: MethodMask::READ_ONLY,
            path_prefix: "/org/alpha".to_string(),
            not_before: 1_000,
            expires_at: 2_000,
            session_binding_hash: sess_a,
        })
        .unwrap();

    // Valid monotonic narrowing chain:
    // GET only, /org/alpha/sub, not_before 1100, expires 1500, holder+audience pinned, max 2 uses.
    let nonce = [0x5Au8; 16];
    let narrowed = root
        .attenuate(Caveat::ActionSubset(MethodMask::GET))
        .unwrap()
        .attenuate(Caveat::PathPrefix("/org/alpha/sub".to_string()))
        .unwrap()
        .attenuate(Caveat::NotBefore(1_100))
        .unwrap()
        .attenuate(Caveat::MaxExpiry(1_500))
        .unwrap()
        .attenuate(Caveat::HolderBinding(alice.node_id()))
        .unwrap()
        .attenuate(Caveat::AudienceBinding(svc_id.node_id()))
        .unwrap()
        .attenuate(Caveat::MaxUses { nonce, max_uses: 2 })
        .unwrap();

    let ok_ctx = CapabilityContext {
        holder: alice.node_id(),
        session_binding_hash: sess_a,
        method: MethodMask::GET,
        resource: "/org/alpha/sub/report",
        now_unix: 1_200,
    };

    // 1. Read -> Write & Read -> Admin escalation rejected BOTH at attenuate() AND at verify()
    //    even with a cryptographically valid HMAC chain forged on the wire!
    assert_eq!(
        root.attenuate(Caveat::ActionSubset(MethodMask::PUT)).unwrap_err(),
        AppError::CapabilityDenied
    );
    assert_eq!(
        root.attenuate(Caveat::ActionSubset(MethodMask::ADMIN)).unwrap_err(),
        AppError::CapabilityDenied
    );
    let wire_write_esc =
        attacker_forge_chained_caveat_wire(&root, &Caveat::ActionSubset(MethodMask::PUT));
    let tok_write_esc = CapabilityToken::decode(&wire_write_esc).unwrap();
    assert_eq!(
        auth.verify(
            &tok_write_esc,
            &CapabilityContext {
                method: MethodMask::PUT,
                resource: "/org/alpha/doc",
                ..ok_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );
    let wire_admin_esc =
        attacker_forge_chained_caveat_wire(&root, &Caveat::ActionSubset(MethodMask::ADMIN));
    let tok_admin_esc = CapabilityToken::decode(&wire_admin_esc).unwrap();
    assert_eq!(
        auth.verify(
            &tok_admin_esc,
            &CapabilityContext {
                method: MethodMask::ADMIN,
                resource: "/org/alpha/doc",
                ..ok_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );

    // 2. Stripped caveat attack -> REJECTED!
    let stripped_bytes = attacker_strip_last_caveat_wire(&narrowed);
    let stripped_tok = CapabilityToken::decode(&stripped_bytes).unwrap();
    assert_eq!(
        auth.verify(&stripped_tok, &ok_ctx),
        Err(AppError::CapabilityDenied)
    );

    // 3. Extended expiry attack (both > root and > previous MaxExpiry) -> REJECTED!
    assert_eq!(
        narrowed.attenuate(Caveat::MaxExpiry(1_800)).unwrap_err(),
        AppError::CapabilityDenied
    );
    let wire_ext_exp = attacker_forge_chained_caveat_wire(&narrowed, &Caveat::MaxExpiry(1_800));
    let tok_ext_exp = CapabilityToken::decode(&wire_ext_exp).unwrap();
    assert_eq!(
        auth.verify(
            &tok_ext_exp,
            &CapabilityContext {
                now_unix: 1_600,
                ..ok_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );
    let wire_ext_root = attacker_forge_chained_caveat_wire(&root, &Caveat::MaxExpiry(2_500));
    let tok_ext_root = CapabilityToken::decode(&wire_ext_root).unwrap();
    assert_eq!(
        auth.verify(
            &tok_ext_root,
            &CapabilityContext {
                now_unix: 2_100,
                resource: "/org/alpha/doc",
                ..ok_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );

    // Premature (now < 1100) and expired (now > 1500) rejected without burning MaxUses!
    assert_eq!(
        auth.verify(
            &narrowed,
            &CapabilityContext {
                now_unix: 1_099,
                ..ok_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );
    assert_eq!(
        auth.verify(
            &narrowed,
            &CapabilityContext {
                now_unix: 1_501,
                ..ok_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );

    // 4. Widened prefix & segment-boundary bypass attacks -> REJECTED!
    for evil_prefix in ["/org", "/", "/org/alpha_evil", "/org/alpha/sub_evil"] {
        assert_eq!(
            narrowed
                .attenuate(Caveat::PathPrefix(evil_prefix.to_string()))
                .unwrap_err(),
            AppError::CapabilityDenied
        );
        let wire_wide = attacker_forge_chained_caveat_wire(
            &narrowed,
            &Caveat::PathPrefix(evil_prefix.to_string()),
        );
        let tok_wide = CapabilityToken::decode(&wire_wide).unwrap();
        assert_eq!(
            auth.verify(
                &tok_wide,
                &CapabilityContext {
                    resource: "/org/alpha/sub/report",
                    ..ok_ctx
                }
            ),
            Err(AppError::CapabilityDenied)
        );
    }
    // Segment-boundary bypass on request path (`/org/alpha_evil` must NOT match `/org/alpha`)!
    assert_eq!(
        auth.verify(
            &root,
            &CapabilityContext {
                resource: "/org/alpha_evil/secret",
                ..ok_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );

    // 5. MaxUses=2 succeeds EXACTLY twice (earlier failed probes did NOT consume budget!),
    //    and 3rd replay is REJECTED!
    assert!(auth.verify(&narrowed, &ok_ctx).is_ok());
    assert!(auth.verify(&narrowed, &ok_ctx).is_ok());
    assert_eq!(auth.verify(&narrowed, &ok_ctx), Err(AppError::CapabilityDenied));

    // 6. Parent-vs-child MaxUses nonce purge-replay resistance:
    //    Child narrows MaxExpiry to 1300 and uses the single-use nonce at t=1250;
    //    purging at t=1301 MUST NOT evict the nonce while root (expires=2000) is still live!
    let single_nonce = [0xA7u8; 16];
    let parent_single = root
        .attenuate(Caveat::MaxUses {
            nonce: single_nonce,
            max_uses: 1,
        })
        .unwrap();
    let short_child = parent_single
        .attenuate(Caveat::MaxExpiry(1_300))
        .unwrap();
    assert!(auth
        .verify(
            &short_child,
            &CapabilityContext {
                resource: "/org/alpha/doc",
                now_unix: 1_250,
                ..ok_ctx
            }
        )
        .is_ok());
    auth.verifier_mut().purge_expired_nonces(1_301);
    assert_eq!(
        auth.verify(
            &parent_single,
            &CapabilityContext {
                resource: "/org/alpha/doc",
                now_unix: 1_301,
                ..ok_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );
}

// =========================================================================
// SEC-APP-02: Cross-Session & Cross-Audience Replay Rejection (+ SEC-ALL-03)
// =========================================================================

#[test]
fn sec_app_02_cross_session_cross_audience_and_non_oracle_rejection() {
    let svc_a_id = RnetIdentity::from_seed(301);
    let svc_b_id = RnetIdentity::from_seed(302);
    let alice = RnetIdentity::from_seed(401);
    let mallory = RnetIdentity::from_seed(402);
    let sess_a = session_hash(0x11);
    let sess_b = session_hash(0x22);

    let mut auth_a = CapabilityAuthority::new(svc_a_id.clone());
    // Service B even trusts Service A as a valid issuer, yet MUST reject tokens
    // whose audience is Service A!
    let mut verifier_b = auth_a.verifier_for_audience(svc_b_id.node_id());

    let tok = auth_a
        .mint(RootGrantSpec {
            audience: svc_a_id.node_id(),
            holder: alice.node_id(),
            allowed_methods: MethodMask::READ_ONLY,
            path_prefix: "/objects/vault".to_string(),
            not_before: 100,
            expires_at: 900,
            session_binding_hash: sess_a,
        })
        .unwrap();

    // Legitimate call on (Alice, Service A, Session A) succeeds.
    let valid_ctx = CapabilityContext {
        holder: alice.node_id(),
        session_binding_hash: sess_a,
        method: MethodMask::GET,
        resource: "/objects/vault/item1",
        now_unix: 500,
    };
    assert!(auth_a.verify(&tok, &valid_ctx).is_ok());

    // 1. Session-A token replayed on Session B -> REJECTED.
    assert_eq!(
        auth_a.verify(
            &tok,
            &CapabilityContext {
                session_binding_hash: sess_b,
                ..valid_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );

    // 2. Service-A token replayed on Service B -> REJECTED.
    assert_eq!(
        verifier_b.verify(&tok, &valid_ctx),
        Err(AppError::CapabilityDenied)
    );

    // 3. Holder-A token replayed by Mallory -> REJECTED.
    assert_eq!(
        auth_a.verify(
            &tok,
            &CapabilityContext {
                holder: mallory.node_id(),
                ..valid_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );

    // 4. Stolen-token rebinding attack: Mallory appends valid-HMAC HolderBinding(Mallory)
    //    or AudienceBinding(Service B) -> REJECTED!
    let rebind_holder =
        attacker_forge_chained_caveat_wire(&tok, &Caveat::HolderBinding(mallory.node_id()));
    let rebind_holder_tok = CapabilityToken::decode(&rebind_holder).unwrap();
    assert_eq!(
        auth_a.verify(
            &rebind_holder_tok,
            &CapabilityContext {
                holder: mallory.node_id(),
                ..valid_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );
    let rebind_aud =
        attacker_forge_chained_caveat_wire(&tok, &Caveat::AudienceBinding(svc_b_id.node_id()));
    let rebind_aud_tok = CapabilityToken::decode(&rebind_aud).unwrap();
    assert_eq!(
        verifier_b.verify(&rebind_aud_tok, &valid_ctx),
        Err(AppError::CapabilityDenied)
    );

    // 5. All-zero session binding rejected fail-closed.
    assert_eq!(
        auth_a.verify(
            &tok,
            &CapabilityContext {
                session_binding_hash: [0u8; 32],
                ..valid_ctx
            }
        ),
        Err(AppError::CapabilityDenied)
    );

    // 6. SEC-ALL-03 Non-Oracle Wire Uniformity across distinct failure modes:
    let mut server = CapabilityObjectServer::with_authority_and_config(
        CapabilityAuthority::new(svc_a_id.clone()),
        ServerConfig::default(),
    )
    .unwrap();
    let srv_tok = server
        .authority()
        .mint(RootGrantSpec {
            audience: svc_a_id.node_id(),
            holder: alice.node_id(),
            allowed_methods: MethodMask::GET,
            path_prefix: "/objects/vault".to_string(),
            not_before: 100,
            expires_at: 900,
            session_binding_hash: sess_a,
        })
        .unwrap();
    let tok_bytes = srv_tok.encode().unwrap();
    let mut bad_mac_bytes = tok_bytes.clone();
    *bad_mac_bytes.last_mut().unwrap() ^= 0xFF;

    let cases = [
        // Wrong session
        (alice.node_id(), sess_b, 500u64, "GET", "/objects/vault/a", tok_bytes.clone()),
        // Expired
        (alice.node_id(), sess_a, 999u64, "GET", "/objects/vault/a", tok_bytes.clone()),
        // Wrong holder
        (mallory.node_id(), sess_a, 500u64, "GET", "/objects/vault/a", tok_bytes.clone()),
        // Disallowed method (PUT vs GET)
        (alice.node_id(), sess_a, 500u64, "PUT", "/objects/vault/a", tok_bytes.clone()),
        // Disallowed path
        (alice.node_id(), sess_a, 500u64, "GET", "/objects/other/a", tok_bytes.clone()),
        // Corrupted MAC
        (alice.node_id(), sess_a, 500u64, "GET", "/objects/vault/a", bad_mac_bytes),
        // Garbage token bytes
        (alice.node_id(), sess_a, 500u64, "GET", "/objects/vault/a", b"not-a-token".to_vec()),
    ];

    let mut canonical_wire_err: Option<AppResponseFrame> = None;
    for (i, (caller, sess, now, method, res, cap)) in cases.into_iter().enumerate() {
        let frame = AppFrame {
            flags: FLAG_END_STREAM,
            stream_id: (i + 1) as u64,
            payload: AppFramePayload::Request(AppRequestFrame {
                method: method.to_string(),
                resource: res.to_string(),
                headers: Vec::new(),
                capability_bytes: cap,
                body: Vec::new(),
            }),
        };
        let out = server.handle_wire_frame(caller, &sess, now, frame).unwrap();
        assert_eq!(out.len(), 1);
        let AppFramePayload::Response(resp) = &out[0].payload else {
            panic!("expected response frame");
        };
        assert_eq!(resp.status, 403);
        assert_eq!(resp.body, b"access denied");
        assert!(resp.manifest.is_none());
        if let Some(ref expected) = canonical_wire_err {
            assert_eq!(resp, expected, "wire error must be uniform non-oracle");
        } else {
            canonical_wire_err = Some(resp.clone());
        }
    }
}

// =========================================================================
// SEC-APP-03: BLAKE3 Merkle Chunk Tamper, Truncation, Swap & Substitution
// =========================================================================

#[test]
fn sec_app_03_merkle_incremental_tamper_truncation_swap_and_substitution() {
    // 1. Verify happy path across 0B, 1B, exact multiple, and odd chunk counts (3, 5, 7, 13).
    for &(len, cs) in &[
        (0usize, 64u32),
        (1, 64),
        (64, 64),
        (256, 64),
        (64 * 3 - 7, 64),
        (64 * 5 + 13, 64),
        (64 * 7 + 1, 64),
        (32 * 13 + 5, 32),
    ] {
        let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let obj = MerkleObject::from_bytes(data.clone(), cs).unwrap();
        let manifest = obj.manifest();
        let proofs = obj.all_chunk_proofs().unwrap();

        let mut verifier = IncrementalMerkleVerifier::new(obj.root_commitment(), manifest).unwrap();
        let mut assembled = Vec::with_capacity(len);
        for p in &proofs {
            // Also verify wire round-trip of each proof.
            let encoded = p.encode().unwrap();
            let decoded = MerkleChunkProof::decode(&encoded).unwrap();
            let chunk = verifier.verify_next_chunk(&decoded).unwrap();
            assembled.extend_from_slice(chunk);
        }
        let finalized_root = verifier.finish().unwrap();
        assert_eq!(finalized_root, obj.root_commitment());
        assert_eq!(assembled, data);
    }

    // Build a 5-chunk object (300 bytes at 64B chunk size -> chunks: 64, 64, 64, 64, 44).
    let payload: Vec<u8> = (0..300u32).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    let obj = MerkleObject::from_bytes(payload, 64).unwrap();
    let proofs = obj.all_chunk_proofs().unwrap();
    assert_eq!(proofs.len(), 5);

    // 2. 1-bit chunk flip -> REJECTED before delivering bytes!
    for target_idx in 0..proofs.len() {
        let mut v = IncrementalMerkleVerifier::new(obj.root_commitment(), obj.manifest()).unwrap();
        for p in &proofs[..target_idx] {
            v.verify_next_chunk(p).unwrap();
        }
        let before_bytes = v.verified_bytes();
        let mut tampered = proofs[target_idx].clone();
        tampered.chunk_data[0] ^= 0x01;
        assert_eq!(v.verify_next_chunk(&tampered), Err(AppError::IntegrityFailed));
        assert_eq!(v.verified_bytes(), before_bytes, "must not advance on tamper");
    }

    // 3. 1-bit sibling hash flip -> REJECTED!
    {
        let mut v = IncrementalMerkleVerifier::new(obj.root_commitment(), obj.manifest()).unwrap();
        let mut bad_sib = proofs[0].clone();
        bad_sib.siblings[0][15] ^= 0x40;
        assert_eq!(v.verify_next_chunk(&bad_sib), Err(AppError::IntegrityFailed));
    }

    // 4. Tail truncation (missing final chunk) -> finish() REJECTED!
    {
        let mut v = IncrementalMerkleVerifier::new(obj.root_commitment(), obj.manifest()).unwrap();
        for p in &proofs[..4] {
            v.verify_next_chunk(p).unwrap();
        }
        assert!(!v.is_complete());
        assert_eq!(v.finish(), Err(AppError::IntegrityFailed));
    }

    // 5. Tail truncation (final chunk shortened by 1 byte) -> REJECTED!
    {
        let mut v = IncrementalMerkleVerifier::new(obj.root_commitment(), obj.manifest()).unwrap();
        for p in &proofs[..4] {
            v.verify_next_chunk(p).unwrap();
        }
        let mut short_last = proofs[4].clone();
        short_last.chunk_data.pop();
        assert_eq!(v.verify_next_chunk(&short_last), Err(AppError::IntegrityFailed));
    }

    // 6. Tail truncation (forged manifest claiming shorter total_len) -> REJECTED!
    {
        let forged_manifest = MerkleManifest {
            total_len: 256,
            ..obj.manifest()
        };
        assert_eq!(
            IncrementalMerkleVerifier::new(obj.root_commitment(), forged_manifest).unwrap_err(),
            AppError::IntegrityFailed
        );
    }

    // 7. Chunk swap i <-> j -> REJECTED in all permutations!
    {
        let mut v = IncrementalMerkleVerifier::new(obj.root_commitment(), obj.manifest()).unwrap();
        // 7a. Send chunk 1's genuine proof in slot 0
        assert_eq!(v.verify_next_chunk(&proofs[1]), Err(AppError::IntegrityFailed));
        // 7b. Put chunk 1's bytes inside chunk 0's proof
        let swapped_data = MerkleChunkProof {
            chunk_index: 0,
            chunk_data: proofs[1].chunk_data.clone(),
            siblings: proofs[0].siblings.clone(),
        };
        assert_eq!(v.verify_next_chunk(&swapped_data), Err(AppError::IntegrityFailed));
        // 7c. Relabel chunk 1's proof index as 0
        let relabeled = MerkleChunkProof {
            chunk_index: 0,
            chunk_data: proofs[1].chunk_data.clone(),
            siblings: proofs[1].siblings.clone(),
        };
        assert_eq!(v.verify_next_chunk(&relabeled), Err(AppError::IntegrityFailed));
    }

    // 8. Leaf-as-internal substitution -> REJECTED!
    {
        // Build a 2-chunk (128B) object whose tree_root = hash_internal(L0, L1).
        let two_chunk_data: Vec<u8> = (0..128u8).collect();
        let obj2 = MerkleObject::from_bytes(two_chunk_data, 64).unwrap();
        let l0 = hash_leaf(0, &obj2.data()[0..64]);
        let l1 = hash_leaf(1, &obj2.data()[64..128]);
        assert_eq!(obj2.tree_root(), hash_internal(&l0, &l1));

        // 8a. Domain separation proves hash_leaf(0, L0 || L1) != hash_internal(L0, L1).
        let mut concat_64 = Vec::with_capacity(64);
        concat_64.extend_from_slice(&l0);
        concat_64.extend_from_slice(&l1);
        assert_ne!(hash_leaf(0, &concat_64), hash_internal(&l0, &l1));

        // 8b. Even if attacker builds a 1-chunk object whose single leaf IS `L0 || L1`,
        //     its tree_root and root_commitment CANNOT match `obj2`.
        let fake_single = MerkleObject::from_bytes(concat_64.clone(), 64).unwrap();
        assert_ne!(fake_single.tree_root(), obj2.tree_root());
        assert_ne!(fake_single.root_commitment(), obj2.root_commitment());
        assert_eq!(
            IncrementalMerkleVerifier::new(obj2.root_commitment(), fake_single.manifest())
                .unwrap_err(),
            AppError::IntegrityFailed
        );

        // 8c. Attempt to substitute an internal node hash `H01` of a 4-chunk object as
        //     a leaf with a shortened 1-sibling proof `[H23]` -> REJECTED!
        let four_chunk_data: Vec<u8> = (0..128u8).collect();
        let obj4 = MerkleObject::from_bytes(four_chunk_data, 32).unwrap();
        let p4 = obj4.all_chunk_proofs().unwrap();
        assert_eq!(p4.len(), 4);
        let h01 = hash_internal(
            &hash_leaf(0, &obj4.data()[0..32]),
            &hash_leaf(1, &obj4.data()[32..64]),
        );
        let forged_short_proof = MerkleChunkProof {
            chunk_index: 0,
            chunk_data: h01.to_vec(),
            siblings: vec![p4[0].siblings[1]], // omit leaf sibling, supply only H23!
        };
        let mut v4 =
            IncrementalMerkleVerifier::new(obj4.root_commitment(), obj4.manifest()).unwrap();
        assert_eq!(
            v4.verify_next_chunk(&forged_short_proof),
            Err(AppError::IntegrityFailed)
        );
        // Also ensure root commitment cannot be faked with hash_root(32, 32, &obj4.tree_root()).
        assert_ne!(
            hash_root(32, 32, &obj4.tree_root()),
            obj4.root_commitment()
        );
    }

    // 9. Extra trailing sibling rejected & hostile u16::MAX sibling count rejected before alloc.
    {
        let mut v = IncrementalMerkleVerifier::new(obj.root_commitment(), obj.manifest()).unwrap();
        let mut extra_sib = proofs[0].clone();
        extra_sib.siblings.push([0xAA; 32]);
        assert_eq!(v.verify_next_chunk(&extra_sib), Err(AppError::IntegrityFailed));

        let mut hostile = Vec::new();
        hostile.extend_from_slice(&0u64.to_be_bytes());
        hostile.extend_from_slice(&4u32.to_be_bytes());
        hostile.extend_from_slice(b"test");
        hostile.extend_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(
            MerkleChunkProof::decode(&hostile),
            Err(AppError::LimitExceeded)
        );
    }
}

// =========================================================================
// SEC-APP-04: Framing, Memory-Exhaustion DoS, Smuggling & Drop Zeroization
// =========================================================================

#[test]
fn sec_app_04_framing_oom_caps_caveat_depth_header_flood_and_slow_streams() {
    // 1. Hostile u32::MAX frame length prefix -> O(1) LimitExceeded, zero OOM, zero panic!
    let mut hostile_hdr = Vec::with_capacity(APP_FRAME_HEADER_LEN + 4);
    hostile_hdr.extend_from_slice(&MAGIC_APP);
    hostile_hdr.push(PROTOCOL_VERSION);
    hostile_hdr.push(AppMsgType::Request as u8);
    hostile_hdr.extend_from_slice(&FLAG_END_STREAM.to_be_bytes());
    hostile_hdr.extend_from_slice(&1u64.to_be_bytes());
    hostile_hdr.extend_from_slice(&u32::MAX.to_be_bytes());
    hostile_hdr.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    assert_eq!(AppFrame::decode(&hostile_hdr), Err(AppError::LimitExceeded));

    // Also feed byte-by-byte into AppStreamMux: MUST reject on byte 20 immediately!
    let mut mux = AppStreamMux::new();
    for &b in &hostile_hdr[..19] {
        let frames = mux.feed_bytes(&[b], 100).unwrap();
        assert!(frames.is_empty());
    }
    assert_eq!(
        mux.feed_bytes(&[hostile_hdr[19]], 100),
        Err(AppError::LimitExceeded)
    );
    assert_eq!(mux.ingress_buffered_bytes(), 0);

    // 2. Truncated frames at every offset + trailing garbage rejected with zero panics.
    let good_frame = AppFrame {
        flags: FLAG_END_STREAM,
        stream_id: 7,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/hello".to_string(),
            headers: vec![("x-trace".to_string(), "abc-123".to_string())],
            capability_bytes: vec![1, 2, 3, 4],
            body: b"ping".to_vec(),
        }),
    };
    let encoded = good_frame.encode().unwrap();
    assert_eq!(AppFrame::decode(&encoded).unwrap(), good_frame);

    for cut in 0..encoded.len() {
        assert!(
            AppFrame::decode(&encoded[..cut]).is_err(),
            "truncated frame at len={cut} unexpectedly decoded"
        );
    }
    let mut with_trailing = encoded.clone();
    with_trailing.push(0x00);
    assert_eq!(
        AppFrame::decode(&with_trailing),
        Err(AppError::MalformedFrame)
    );

    // 3. Excessive caveat depth (> MAX_CAVEAT_DEPTH) rejected both on attenuate() AND wire decode!
    let svc = RnetIdentity::from_seed(501);
    let alice = RnetIdentity::from_seed(502);
    let auth = CapabilityAuthority::new(svc.clone());
    let mut tok = auth
        .mint(RootGrantSpec {
            audience: svc.node_id(),
            holder: alice.node_id(),
            allowed_methods: MethodMask::GET,
            path_prefix: "/objects".to_string(),
            not_before: 10,
            expires_at: 10_000,
            session_binding_hash: session_hash(0x55),
        })
        .unwrap();
    for i in 0..MAX_CAVEAT_DEPTH {
        tok = tok
            .attenuate(Caveat::MaxExpiry(10_000 - i as u64))
            .unwrap();
    }
    assert_eq!(tok.caveat_depth(), MAX_CAVEAT_DEPTH);
    assert_eq!(
        tok.attenuate(Caveat::MaxExpiry(9_000)).unwrap_err(),
        AppError::LimitExceeded
    );

    // Wire token claiming u16::MAX caveats rejected before allocation!
    let mut hostile_cap = WireWriter::with_max_len(512);
    hostile_cap.write_magic(CAP_TOKEN_MAGIC).unwrap();
    hostile_cap.write_u8(PROTOCOL_VERSION).unwrap();
    hostile_cap.write_u8(PROTOCOL_VERSION).unwrap();
    hostile_cap.write_bytes(&[1u8; 16]).unwrap();
    hostile_cap.write_node_id(&svc.node_id()).unwrap();
    hostile_cap.write_node_id(&svc.node_id()).unwrap();
    hostile_cap.write_node_id(&alice.node_id()).unwrap();
    hostile_cap.write_u16(MethodMask::GET.bits()).unwrap();
    hostile_cap.write_str_u16("/objects").unwrap();
    hostile_cap.write_u64(10).unwrap();
    hostile_cap.write_u64(10_000).unwrap();
    hostile_cap.write_bytes(&session_hash(0x55)).unwrap();
    hostile_cap.write_bytes(&[2u8; 64]).unwrap();
    hostile_cap.write_u16(u16::MAX).unwrap(); // hostile caveat_count!
    assert_eq!(
        CapabilityToken::decode(hostile_cap.as_slice()).unwrap_err(),
        AppError::LimitExceeded
    );

    // 4. Header flood (> MAX_HEADERS and > MAX_HEADER_BYTES and duplicate keys) rejected!
    let too_many_headers: Vec<(String, String)> = (0..=MAX_HEADERS)
        .map(|i| (format!("x-h-{i}"), "v".to_string()))
        .collect();
    let flood_frame = AppFrame {
        flags: FLAG_END_STREAM,
        stream_id: 1,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: too_many_headers,
            capability_bytes: Vec::new(),
            body: Vec::new(),
        }),
    };
    assert_eq!(flood_frame.encode(), Err(AppError::LimitExceeded));

    let oversized_headers: Vec<(String, String)> = (0..10)
        .map(|i| (format!("x-big-{i}"), "a".repeat(MAX_HEADER_BYTES / 8)))
        .collect();
    let big_hdr_frame = AppFrame {
        flags: FLAG_END_STREAM,
        stream_id: 1,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: oversized_headers,
            capability_bytes: Vec::new(),
            body: Vec::new(),
        }),
    };
    assert_eq!(big_hdr_frame.encode(), Err(AppError::LimitExceeded));

    let dup_hdr_frame = AppFrame {
        flags: FLAG_END_STREAM,
        stream_id: 1,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: vec![
                ("x-dup".to_string(), "1".to_string()),
                ("x-dup".to_string(), "2".to_string()),
            ],
            capability_bytes: Vec::new(),
            body: Vec::new(),
        }),
    };
    assert_eq!(dup_hdr_frame.encode(), Err(AppError::MalformedFrame));

    // Wire-level hostile header count (u16::MAX) rejected before allocation!
    let mut bad_body = WireWriter::with_max_len(64);
    bad_body.write_str_u16("GET").unwrap();
    bad_body.write_str_u16("/objects/a").unwrap();
    bad_body.write_u16(u16::MAX).unwrap(); // hostile header count
    let mut raw_hdr_flood = Vec::new();
    raw_hdr_flood.extend_from_slice(&MAGIC_APP);
    raw_hdr_flood.push(PROTOCOL_VERSION);
    raw_hdr_flood.push(AppMsgType::Request as u8);
    raw_hdr_flood.extend_from_slice(&FLAG_END_STREAM.to_be_bytes());
    raw_hdr_flood.extend_from_slice(&1u64.to_be_bytes());
    raw_hdr_flood.extend_from_slice(&(bad_body.len() as u32).to_be_bytes());
    raw_hdr_flood.extend_from_slice(bad_body.as_slice());
    assert_eq!(AppFrame::decode(&raw_hdr_flood), Err(AppError::LimitExceeded));

    // 5. Concurrent stream flood (> MAX_CONCURRENT_STREAMS) & slow partial stream reaping!
    let mut mux = AppStreamMux::with_config(MuxConfig {
        max_frame_len: MAX_FRAME_LEN,
        max_concurrent_streams: MAX_CONCURRENT_STREAMS,
        stream_idle_timeout_secs: 10,
        ..MuxConfig::default()
    })
    .unwrap();

    for sid in 1..=(MAX_CONCURRENT_STREAMS as u64) {
        let open_frame = AppFrame {
            flags: 0, // intentionally no FLAG_END_STREAM (keeps stream open)
            stream_id: sid,
            payload: AppFramePayload::Request(AppRequestFrame {
                method: "GET".to_string(),
                resource: "/objects/a".to_string(),
                headers: Vec::new(),
                capability_bytes: Vec::new(),
                body: Vec::new(),
            }),
        };
        let decoded = mux.feed_bytes(&open_frame.encode().unwrap(), 1_000).unwrap();
        assert_eq!(decoded.len(), 1);
    }
    assert_eq!(mux.active_stream_count(), MAX_CONCURRENT_STREAMS);

    // Stream #65 MUST be rejected!
    let overflow_frame = AppFrame {
        flags: 0,
        stream_id: (MAX_CONCURRENT_STREAMS as u64) + 1,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: Vec::new(),
        }),
    };
    assert_eq!(
        mux.feed_bytes(&overflow_frame.encode().unwrap(), 1_000),
        Err(AppError::StreamLimitExceeded)
    );

    // Also feed a slow partial frame (only 12 bytes of header) at t=1000, then stall!
    assert!(mux.feed_bytes(&encoded[..12], 1_000).unwrap().is_empty());
    assert_eq!(mux.ingress_buffered_bytes(), 12);

    // At t=1011 (> 10s idle timeout), reap_idle_streams reclaims ALL 64 stalled streams + 1 stalled ingress!
    let reaped = mux.reap_idle_streams(1_011);
    assert_eq!(reaped, MAX_CONCURRENT_STREAMS + 1);
    assert_eq!(mux.active_stream_count(), 0);
    assert_eq!(mux.ingress_buffered_bytes(), 0);
    assert_eq!(mux.total_stream_bytes(), 0);

    // Valid slow trickle 1 byte at a time within timeout decodes cleanly.
    let mut got = Vec::new();
    for &b in &encoded {
        got.extend(mux.feed_bytes(&[b], 1_012).unwrap());
    }
    assert_eq!(got, vec![good_frame]);
    assert_eq!(mux.active_stream_count(), 0);

    // Slowloris 1-byte-every-5s trickle exceeding total frame timeout (10s) MUST abort!
    assert!(mux.feed_bytes(&encoded[..1], 2_000).unwrap().is_empty());
    assert!(mux.feed_bytes(&encoded[1..2], 2_005).unwrap().is_empty());
    assert!(mux.feed_bytes(&encoded[2..3], 2_010).unwrap().is_empty());
    assert_eq!(
        mux.feed_bytes(&encoded[3..4], 2_011),
        Err(AppError::LimitExceeded)
    );
    assert_eq!(mux.ingress_buffered_bytes(), 0);

    // 6. FINDING-APP-4: FLAG_HAS_MERKLE rejected on non-Response frames (encode & decode),
    //    default mux accepts a full MAX_FRAME_LEN frame, and invalid Frame 2 rolls back Frame 1!
    let bad_merkle_flag = AppFrame {
        flags: FLAG_END_STREAM | FLAG_HAS_MERKLE,
        stream_id: 9,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: Vec::new(),
        }),
    };
    assert_eq!(bad_merkle_flag.encode(), Err(AppError::MalformedFrame));
    let mut bad_flag_wire = encoded.clone();
    let bogus_flags = (FLAG_END_STREAM | FLAG_HAS_MERKLE).to_be_bytes();
    bad_flag_wire[6] = bogus_flags[0];
    bad_flag_wire[7] = bogus_flags[1];
    assert_eq!(AppFrame::decode(&bad_flag_wire), Err(AppError::MalformedFrame));

    // Default mux accepts a full MAX_FRAME_LEN body (MAX_STREAM_BUFFER_BYTES >= 20 + MAX_FRAME_LEN).
    let mut default_mux = AppStreamMux::new();
    let big_body = vec![0x41u8; MAX_FRAME_LEN - 64];
    let big_frame = AppFrame {
        flags: FLAG_END_STREAM,
        stream_id: 1,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: "PUT".to_string(),
            resource: "/objects/big".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: big_body,
        }),
    };
    let big_wire = big_frame.encode().unwrap();
    assert_eq!(
        default_mux.feed_bytes(&big_wire, 3_000).unwrap(),
        vec![big_frame]
    );

    // Transactional rollback: valid Frame 1 (no END_STREAM) + invalid Frame 2 in same feed_bytes
    // MUST NOT strand Frame 1's stream open!
    let open_f1 = AppFrame {
        flags: 0,
        stream_id: 42,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: Vec::new(),
        }),
    };
    let mut combined = open_f1.encode().unwrap();
    combined.extend_from_slice(&hostile_hdr);
    assert_eq!(
        default_mux.feed_bytes(&combined, 3_001),
        Err(AppError::LimitExceeded)
    );
    assert_eq!(
        default_mux.active_stream_count(),
        0,
        "failed Frame 2 must not strand Frame 1's stream open"
    );
    assert_eq!(default_mux.total_stream_bytes(), 0);
}

#[test]
fn sec_app_04_dedup_path_index_rpc_quota_and_nonce_flood_isolation() {
    // 1. FINDING-APP-1: Deduplicated PUT path_index DoS & RPC body/output size caps.
    let svc_id = RnetIdentity::from_seed(801);
    let alice = RnetIdentity::from_seed(802);
    let mallory = RnetIdentity::from_seed(803);
    let sess_a = session_hash(0x81);
    let sess_m = session_hash(0x82);

    let mut server = CapabilityObjectServer::with_authority_and_config(
        CapabilityAuthority::new(svc_id.clone()),
        ServerConfig {
            chunk_size: 64,
            max_objects: 16,
            max_paths: 8,
            max_object_bytes: 128,
            max_total_storage_bytes: 4096,
            max_sessions: 16,
        },
    )
    .unwrap();
    server.set_now_unix(Some(1_500));
    server.bind_session(alice.node_id(), sess_a).unwrap();
    server
        .register_rpc("/rpc/expand", MethodMask::RPC, |_cap, _body| {
            Ok(vec![0xAB; 256]) // exceeds max_object_bytes (128)
        })
        .unwrap();

    let alice_tok = server
        .authority()
        .mint(RootGrantSpec {
            audience: svc_id.node_id(),
            holder: alice.node_id(),
            allowed_methods: MethodMask::ALL,
            path_prefix: "/".to_string(),
            not_before: 1_000,
            expires_at: 2_000,
            session_binding_hash: sess_a,
        })
        .unwrap();
    let alice_tok_bytes = alice_tok.encode().unwrap();

    // Upload 8 distinct paths with the SAME 1-byte body -> deduplicated to 1 object, 8 paths.
    for i in 0..8 {
        let resp = server
            .handle_request(AppRequest {
                caller: alice.node_id(),
                resource: format!("/objects/dup/{i}"),
                method: "PUT".to_string(),
                capability_bytes: alice_tok_bytes.clone(),
                body: b"x".to_vec(),
            })
            .unwrap();
        assert_eq!(resp.status, 201);
    }
    assert_eq!(server.stored_object_count(), 1);
    assert_eq!(server.stored_path_count(), 8);

    // 9th distinct path with identical deduplicated body MUST hit max_paths cap!
    assert_eq!(
        server.handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/objects/dup/overflow".to_string(),
            method: "PUT".to_string(),
            capability_bytes: alice_tok_bytes.clone(),
            body: b"x".to_vec(),
        }),
        Err(AppError::LimitExceeded)
    );
    assert_eq!(server.stored_path_count(), 8);

    // Overwriting an existing path still succeeds (does not grow path_index).
    assert!(server
        .handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/objects/dup/0".to_string(),
            method: "PUT".to_string(),
            capability_bytes: alice_tok_bytes.clone(),
            body: b"y".to_vec(),
        })
        .is_ok());
    assert_eq!(server.stored_path_count(), 8);

    // RPC request body > max_object_bytes rejected!
    assert_eq!(
        server.handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/rpc/echo".to_string(),
            method: "RPC".to_string(),
            capability_bytes: alice_tok_bytes.clone(),
            body: vec![0x55; 129],
        }),
        Err(AppError::LimitExceeded)
    );
    // Custom RPC handler output > max_object_bytes rejected!
    assert_eq!(
        server.handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/rpc/expand".to_string(),
            method: "RPC".to_string(),
            capability_bytes: alice_tok_bytes,
            body: b"go".to_vec(),
        }),
        Err(AppError::LimitExceeded)
    );

    // 2. FINDING-APP-2: Per-token & per-holder MaxUses nonce quotas isolate honest users!
    let mut auth = CapabilityAuthority::new(svc_id.clone());
    let mallory_root = auth
        .mint(RootGrantSpec {
            audience: svc_id.node_id(),
            holder: mallory.node_id(),
            allowed_methods: MethodMask::GET,
            path_prefix: "/objects/public".to_string(),
            not_before: 1_000,
            expires_at: 9_000,
            session_binding_hash: sess_m,
        })
        .unwrap();
    let mallory_ctx = CapabilityContext {
        holder: mallory.node_id(),
        session_binding_hash: sess_m,
        method: MethodMask::GET,
        resource: "/objects/public/a",
        now_unix: 1_500,
    };

    // Mallory floods distinct MaxUses nonces from her single token: capped at MAX_NONCES_PER_TOKEN!
    for i in 0..MAX_NONCES_PER_TOKEN {
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let child = mallory_root
            .attenuate(Caveat::MaxUses { nonce, max_uses: 1 })
            .unwrap();
        assert!(auth.verify(&child, &mallory_ctx).is_ok());
    }
    let overflow_child = mallory_root
        .attenuate(Caveat::MaxUses {
            nonce: [0xFF; 16],
            max_uses: 1,
        })
        .unwrap();
    assert_eq!(
        auth.verify(&overflow_child, &mallory_ctx),
        Err(AppError::CapabilityDenied)
    );

    // Even if Mallory has multiple distinct root tokens, she hits MAX_NONCES_PER_HOLDER!
    let mut total_mallory = MAX_NONCES_PER_TOKEN;
    for t_idx in 1..6u8 {
        let tok = auth
            .mint(RootGrantSpec {
                audience: svc_id.node_id(),
                holder: mallory.node_id(),
                allowed_methods: MethodMask::GET,
                path_prefix: "/objects/public".to_string(),
                not_before: 1_000,
                expires_at: 9_000,
                session_binding_hash: sess_m,
            })
            .unwrap();
        for i in 0..MAX_NONCES_PER_TOKEN {
            let mut nonce = [t_idx; 16];
            nonce[8..].copy_from_slice(&(i as u64).to_be_bytes());
            let child = tok
                .attenuate(Caveat::MaxUses { nonce, max_uses: 1 })
                .unwrap();
            let res = auth.verify(&child, &mallory_ctx);
            if total_mallory < MAX_NONCES_PER_HOLDER {
                assert!(res.is_ok());
                total_mallory += 1;
            } else {
                assert_eq!(res, Err(AppError::CapabilityDenied));
            }
        }
    }
    assert_eq!(total_mallory, MAX_NONCES_PER_HOLDER);

    // Honest Alice's fresh MaxUses token STILL verifies cleanly despite Mallory's flood!
    let alice_root = auth
        .mint(RootGrantSpec {
            audience: svc_id.node_id(),
            holder: alice.node_id(),
            allowed_methods: MethodMask::GET,
            path_prefix: "/objects/private".to_string(),
            not_before: 1_000,
            expires_at: 9_000,
            session_binding_hash: sess_a,
        })
        .unwrap();
    let alice_single = alice_root
        .attenuate(Caveat::MaxUses {
            nonce: [0x42; 16],
            max_uses: 1,
        })
        .unwrap();
    let alice_ctx = CapabilityContext {
        holder: alice.node_id(),
        session_binding_hash: sess_a,
        method: MethodMask::GET,
        resource: "/objects/private/doc",
        now_unix: 1_500,
    };
    assert!(auth.verify(&alice_single, &alice_ctx).is_ok());
    assert_eq!(
        auth.verify(&alice_single, &alice_ctx),
        Err(AppError::CapabilityDenied)
    );
}

#[test]
fn sec_app_04_wire_adversarial_fuzz_corpus_zero_panic() {
    // Deterministic adversarial byte corpus testing zero-panic guarantees across
    // all wire decoders (`AppFrame`, `AppStreamMux`, `CapabilityToken`,
    // `MerkleManifest`, `MerkleChunkProof`).
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_byte = || -> u8 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 56) as u8
    };

    for case in 0..256usize {
        let len = case % 193;
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push(next_byte());
        }
        // Inject valid magics on some cases to reach deeper parser branches.
        if len >= 4 {
            match case % 4 {
                0 => buf[..4].copy_from_slice(&MAGIC_APP),
                1 => buf[..4].copy_from_slice(&CAP_TOKEN_MAGIC),
                _ => {}
            }
        }
        let _ = AppFrame::decode(&buf);
        let _ = CapabilityToken::decode(&buf);
        let _ = MerkleManifest::decode(&buf);
        let _ = MerkleChunkProof::decode(&buf);
        let mut mux = AppStreamMux::new();
        let _ = mux.feed_bytes(&buf, 100);
    }
}

#[test]
fn sec_app_04_control_byte_smuggling_and_aegis_bridge_hardening() {
    let alice = RnetIdentity::from_seed(601);
    let bob = RnetIdentity::from_seed(602);
    let adapter = AegisBridgeAdapter::new();

    // 1. Control-byte smuggling in AppFrame (method, resource, header key, header value)
    let smuggled_frames = [
        AppRequestFrame {
            method: "GET\r\n".to_string(),
            resource: "/objects/a".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: Vec::new(),
        },
        AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a\r\nX-Injected: 1".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: Vec::new(),
        },
        AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a\0b".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: Vec::new(),
        },
        AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/../etc/passwd".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: Vec::new(),
        },
        AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/%2e%2e/secret".to_string(),
            headers: Vec::new(),
            capability_bytes: Vec::new(),
            body: Vec::new(),
        },
        AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: vec![("x-bad\r\n".to_string(), "ok".to_string())],
            capability_bytes: Vec::new(),
            body: Vec::new(),
        },
        AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: vec![("x-ok".to_string(), "val\r\nEvil: injected".to_string())],
            capability_bytes: Vec::new(),
            body: Vec::new(),
        },
        AppRequestFrame {
            method: "GET".to_string(),
            resource: "/objects/a".to_string(),
            headers: vec![("x-ok".to_string(), "val\0null".to_string())],
            capability_bytes: Vec::new(),
            body: Vec::new(),
        },
    ];

    for bad in smuggled_frames {
        let frame = AppFrame {
            flags: FLAG_END_STREAM,
            stream_id: 1,
            payload: AppFramePayload::Request(bad),
        };
        assert_eq!(frame.encode(), Err(AppError::MalformedFrame));
    }

    // 2. AegisBridgeAdapter rejects HTTP smuggling, legacy Cookies/Bearer, and caller spoofing!
    let cap_hex = hex::encode(b"dummy-cap-bytes");
    let bad_http_cases = [
        // Transfer-Encoding smuggling
        AegisHttpRequest {
            method: "PUT".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ],
            body: b"hi".to_vec(),
        },
        // Ambient Cookie forbidden
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("Cookie".to_string(), "session=stolen".to_string()),
            ],
            body: Vec::new(),
        },
        // Ambient Bearer Authorization forbidden
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("Authorization".to_string(), "Bearer secret".to_string()),
            ],
            body: Vec::new(),
        },
        // Content-Length mismatch
        AegisHttpRequest {
            method: "PUT".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("Content-Length".to_string(), "999".to_string()),
            ],
            body: b"hi".to_vec(),
        },
        // CRLF header smuggling
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("X-Note".to_string(), "ok\r\nX-Evil: 1".to_string()),
            ],
            body: Vec::new(),
        },
        // Spoofed x-rnet-caller != authenticated tunnel_caller
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                (HEADER_CALLER.to_string(), bob.node_id().to_string()),
            ],
            body: Vec::new(),
        },
        // Path traversal & encoded query/fragment smuggling
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/%2e%2e/secret".to_string(),
            headers: vec![(HEADER_CAPABILITY.to_string(), cap_hex.clone())],
            body: Vec::new(),
        },
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/item%3fadmin=1".to_string(),
            headers: vec![(HEADER_CAPABILITY.to_string(), cap_hex.clone())],
            body: Vec::new(),
        },
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/item%23frag".to_string(),
            headers: vec![(HEADER_CAPABILITY.to_string(), cap_hex.clone())],
            body: Vec::new(),
        },
        // Signed Content-Length (+N) and leading-zero Content-Length smuggling (FINDING-APP-4)
        AegisHttpRequest {
            method: "PUT".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("Content-Length".to_string(), "+2".to_string()),
            ],
            body: b"hi".to_vec(),
        },
        AegisHttpRequest {
            method: "PUT".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("Content-Length".to_string(), "02".to_string()),
            ],
            body: b"hi".to_vec(),
        },
        // Trailer smuggling header
        AegisHttpRequest {
            method: "PUT".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("Trailer".to_string(), "Expires".to_string()),
            ],
            body: b"hi".to_vec(),
        },
        // Non-ASCII / C1 control byte (U+0085 NEL) in header value and HTTP path
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![
                (HEADER_CAPABILITY.to_string(), cap_hex.clone()),
                ("X-Note".to_string(), "ok\u{0085}smuggle".to_string()),
            ],
            body: Vec::new(),
        },
        AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/a\u{0085}b".to_string(),
            headers: vec![(HEADER_CAPABILITY.to_string(), cap_hex.clone())],
            body: Vec::new(),
        },
    ];

    for bad_req in &bad_http_cases {
        assert!(
            adapter.to_app_request(alice.node_id(), bad_req).is_err(),
            "Aegis bridge accepted hostile HTTP request: {bad_req:?}"
        );
    }

    // Empty and odd-length x-rnet-capability hex must return MalformedFrame (not LimitExceeded).
    for malformed_cap in ["", "abc"] {
        let req = AegisHttpRequest {
            method: "GET".to_string(),
            path: "/objects/a".to_string(),
            headers: vec![(HEADER_CAPABILITY.to_string(), malformed_cap.to_string())],
            body: Vec::new(),
        };
        assert_eq!(
            adapter.to_app_request(alice.node_id(), &req),
            Err(AppError::MalformedFrame)
        );
    }

    // Valid round-trip through AegisBridgeAdapter works cleanly (even with deep caveat token!).
    let svc = RnetIdentity::from_seed(603);
    let auth = CapabilityAuthority::new(svc.clone());
    let mut deep_tok = auth
        .mint(RootGrantSpec {
            audience: svc.node_id(),
            holder: alice.node_id(),
            allowed_methods: MethodMask::READ_WRITE,
            path_prefix: "/objects".to_string(),
            not_before: 1,
            expires_at: 10_000,
            session_binding_hash: session_hash(0x77),
        })
        .unwrap();
    for i in 0..16 {
        deep_tok = deep_tok
            .attenuate(Caveat::MaxExpiry(10_000 - i))
            .unwrap();
    }
    let app_req = AppRequest {
        caller: alice.node_id(),
        resource: "/objects/deep".to_string(),
        method: "PUT".to_string(),
        capability_bytes: deep_tok.encode().unwrap(),
        body: b"merkle-backed-payload".to_vec(),
    };
    let http_req = adapter.from_app_request(&app_req).unwrap();
    let roundtrip = adapter.to_app_request(alice.node_id(), &http_req).unwrap();
    assert_eq!(roundtrip, app_req);
}

#[test]
fn sec_app_04_drop_zeroization_debug_redaction_and_end_to_end_server() {
    let svc_id = RnetIdentity::from_seed(701);
    let alice = RnetIdentity::from_seed(702);
    let sess = session_hash(0xCC);

    let mut server = CapabilityObjectServer::with_authority_and_config(
        CapabilityAuthority::new(svc_id.clone()),
        ServerConfig {
            chunk_size: 64,
            ..ServerConfig::default()
        },
    )
    .unwrap();
    server.set_now_unix(Some(1_500));

    // Register a custom RPC handler.
    server
        .register_rpc("/rpc/upper", MethodMask::RPC, |_cap, body| {
            let s = core::str::from_utf8(body).map_err(|_| AppError::MalformedFrame)?;
            Ok(s.to_ascii_uppercase().into_bytes())
        })
        .unwrap();

    let mut tok = server
        .authority()
        .mint(RootGrantSpec {
            audience: svc_id.node_id(),
            holder: alice.node_id(),
            allowed_methods: MethodMask::ALL,
            path_prefix: "/".to_string(),
            not_before: 1_000,
            expires_at: 2_000,
            session_binding_hash: sess,
        })
        .unwrap()
        .attenuate(Caveat::MaxUses {
            nonce: [0x99; 16],
            max_uses: 10,
        })
        .unwrap();

    // 1. Debug output MUST redact secrets across CapabilityToken, CapabilityAuthority,
    //    VerifiedCapability, AppRequestFrame, and AegisHttpRequest (FINDING-APP-3).
    let dbg_tok = format!("{tok:?}");
    assert!(dbg_tok.contains("[REDACTED]"));
    assert!(!dbg_tok.contains("99999999"));
    let dbg_auth = format!("{:?}", server.authority());
    assert!(dbg_auth.contains("[REDACTED]"));

    let tok_bytes = tok.encode().unwrap();
    let tok_hex_snippet = hex::encode(&tok_bytes[tok_bytes.len() - 16..]);

    let req_frame = AppRequestFrame {
        method: "GET".to_string(),
        resource: "/rpc/health".to_string(),
        headers: Vec::new(),
        capability_bytes: tok_bytes.clone(),
        body: Vec::new(),
    };
    let dbg_req_frame = format!("{req_frame:?}");
    assert!(dbg_req_frame.contains("[REDACTED]"));
    assert!(!dbg_req_frame.contains(&format!("{:?}", &tok_bytes[..8])));

    let http_probe = AegisHttpRequest {
        method: "GET".to_string(),
        path: "/rpc/health".to_string(),
        headers: vec![(HEADER_CAPABILITY.to_string(), hex::encode(&tok_bytes))],
        body: Vec::new(),
    };
    let dbg_http = format!("{http_probe:?}");
    assert!(dbg_http.contains("[REDACTED]"));
    assert!(!dbg_http.contains(&tok_hex_snippet));

    let verified_preview = server
        .authority_mut()
        .verify(
            &tok,
            &CapabilityContext {
                holder: alice.node_id(),
                session_binding_hash: sess,
                method: MethodMask::GET,
                resource: "/rpc/health",
                now_unix: 1_500,
            },
        )
        .unwrap();
    let dbg_verified = format!("{verified_preview:?}");
    assert!(dbg_verified.contains("[REDACTED]"));
    assert!(!dbg_verified.contains(&format!("{:?}", verified_preview.token_id)));

    // 2. Zeroization check (exact routine executed by CapabilityToken::drop).
    assert!(!tok.is_zeroized());
    tok.zeroize_in_place();
    assert!(tok.is_zeroized());

    // 3. Fail-closed AppService: caller with NO bound session MUST be rejected!
    assert_eq!(
        server.handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/rpc/health".to_string(),
            method: "GET".to_string(),
            capability_bytes: tok_bytes.clone(),
            body: Vec::new(),
        }),
        Err(AppError::CapabilityDenied)
    );

    // 4. Bind authenticated session and exercise full AppService + Merkle stream + Aegis bridge!
    server.bind_session(alice.node_id(), sess).unwrap();

    let payload: Vec<u8> = (0..310usize).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let put_resp = server
        .handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/objects/docs/spec.bin".to_string(),
            method: "PUT".to_string(),
            capability_bytes: tok_bytes.clone(),
            body: payload.clone(),
        })
        .unwrap();
    assert_eq!(put_resp.status, 201);
    let root_hash = put_resp.content_root_hash.expect("Merkle root commitment");
    let put_manifest = MerkleManifest::decode(&put_resp.body).unwrap();
    put_manifest.verify(Some(&root_hash)).unwrap();

    // Fetch by path & by content hash; map response through AegisBridgeAdapter!
    let get_resp = server
        .handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/objects/docs/spec.bin".to_string(),
            method: "GET".to_string(),
            capability_bytes: tok_bytes.clone(),
            body: Vec::new(),
        })
        .unwrap();
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.content_root_hash, Some(root_hash));
    assert_eq!(get_resp.body, payload);

    let adapter = AegisBridgeAdapter::new();
    let http_resp = adapter.from_app_response(&get_resp).unwrap();
    assert!(http_resp
        .headers
        .iter()
        .any(|(k, v)| k == HEADER_MERKLE_ROOT && v == &hex::encode(root_hash)));
    assert_eq!(adapter.to_app_response(&http_resp).unwrap(), get_resp);

    // Fetch by content hash (`/objects/by-hash/<hex>`).
    let by_hash = server
        .handle_request(AppRequest {
            caller: alice.node_id(),
            resource: format!("/objects/by-hash/{}", hex::encode(root_hash)),
            method: "GET".to_string(),
            capability_bytes: tok_bytes.clone(),
            body: Vec::new(),
        })
        .unwrap();
    assert_eq!(by_hash.body, payload);

    // Incremental Merkle streaming from server!
    let (stream_manifest, chunks) = server
        .get_merkle_stream_in_session(
            AppRequest {
                caller: alice.node_id(),
                resource: "/objects/docs/spec.bin".to_string(),
                method: "GET".to_string(),
                capability_bytes: tok_bytes.clone(),
                body: Vec::new(),
            },
            &sess,
            1_500,
        )
        .unwrap();
    let mut verifier = IncrementalMerkleVerifier::new(root_hash, stream_manifest).unwrap();
    let mut streamed = Vec::new();
    for c in &chunks {
        streamed.extend_from_slice(verifier.verify_next_chunk(c).unwrap());
    }
    assert_eq!(verifier.finish().unwrap(), root_hash);
    assert_eq!(streamed, payload);

    // Custom RPC route works with capability!
    let rpc_resp = server
        .handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/rpc/upper".to_string(),
            method: "RPC".to_string(),
            capability_bytes: tok_bytes.clone(),
            body: b"redeemednet".to_vec(),
        })
        .unwrap();
    assert_eq!(rpc_resp.status, 200);
    assert_eq!(rpc_resp.body, b"REDEEMEDNET");

    // DELETE frees storage accounting cleanly!
    let del_resp = server
        .handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/objects/docs/spec.bin".to_string(),
            method: "DELETE".to_string(),
            capability_bytes: tok_bytes.clone(),
            body: Vec::new(),
        })
        .unwrap();
    assert_eq!(del_resp.status, 200);
    assert_eq!(server.stored_object_count(), 0);
    assert_eq!(server.total_storage_bytes(), 0);

    // Unbind session -> subsequent calls rejected fail-closed!
    server.unbind_session(&alice.node_id());
    assert_eq!(
        server.handle_request(AppRequest {
            caller: alice.node_id(),
            resource: "/rpc/health".to_string(),
            method: "GET".to_string(),
            capability_bytes: tok_bytes,
            body: Vec::new(),
        }),
        Err(AppError::CapabilityDenied)
    );
    assert_ne!(NodeId::ZERO, alice.node_id());
}
