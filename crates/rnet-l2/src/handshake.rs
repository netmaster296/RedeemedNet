//! Mutually authenticated L2 link handshake (`SEC-L2-01`, `SEC-L2-02`, `SEC-L2-03`, `SEC-L2-06`).
//!
//! Protocol flow (5 messages, zero state allocated before valid stateless cookie):
//! 1. `InitProbe` (`I -> R`, `>= 148B`): carries `(client_nonce, client_challenge, segment_id)`.
//! 2. `CookieReply` (`R -> I`, exact `42B`, `0.28x` anti-amplification): stateless `CookieEngine` token.
//! 3. `HandshakeInit` (`I -> R`): echoes cookie + `(I_node, I_ed, I_x, E_I, expected_R)` + Ed25519 sig over `transcript_1`.
//! 4. `HandshakeResp` (`R -> I`): verifies cookie + `I_node == H(I_ed)` + `init_sig`; computes Quad-DH
//!    (`ee || es || se || ss`); replies with `(R_node, R_ed, R_x, E_R, resp_confirm_mac, resp_sig)`.
//! 5. `HandshakeFinish` (`I -> R`): verifies `R_node == H(R_ed)` + `resp_sig` + `resp_confirm_mac`;
//!    sends `(init_confirm_mac, fin_sig)`. Both sides install `ForwardSecretRatchet` keyed by
//!    `(session_master, transcript_2_full)` with opposite directional tags (`tx != rx`).

use core::fmt;

use rand::RngCore;
use rnet_core::cookie::CookieToken;
use rnet_core::crypto::{hkdf_derive, hmac_sha256_parts, CoreError, SecretBytes};
use rnet_core::identity::{verify_sig, RnetIdentity};
use rnet_core::types::{InterfaceId, LinkId, NodeId};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

use crate::wire::{
    HandshakeFinishPayload, HandshakeInitPayload, HandshakeRespPayload, L2Header, L2_HEADER_LEN,
};

/// Domain separation tags (`SEC-CORE-01`: unique versioned `"rnet-v1:l2:<purpose>"`).
pub const L2_DOMAIN_COOKIE: &[u8] = b"rnet-v1:l2:cookie";
pub const L2_DOMAIN_TRANSCRIPT_1: &[u8] = b"rnet-v1:l2:transcript-1\0";
pub const L2_DOMAIN_TRANSCRIPT_2: &[u8] = b"rnet-v1:l2:transcript-2\0";
pub const L2_DOMAIN_TRANSCRIPT_2_FULL: &[u8] = b"rnet-v1:l2:transcript-2-full\0";
pub const L2_DOMAIN_TRANSCRIPT_3: &[u8] = b"rnet-v1:l2:transcript-3\0";
pub const L2_DOMAIN_HS_INIT_SIG: &[u8] = b"rnet-v1:l2:hs-init";
pub const L2_DOMAIN_HS_RESP_SIG: &[u8] = b"rnet-v1:l2:hs-resp";
pub const L2_DOMAIN_HS_FIN_SIG: &[u8] = b"rnet-v1:l2:hs-fin";
pub const L2_DOMAIN_SESSION_MASTER: &[u8] = b"rnet-v1:l2:session-master";
pub const L2_DOMAIN_HS_RESP_MAC: &[u8] = b"rnet-v1:l2:hs-resp-mac";
pub const L2_DOMAIN_HS_FIN_MAC: &[u8] = b"rnet-v1:l2:hs-fin-mac";
pub const L2_DOMAIN_LSA_SIG: &[u8] = b"rnet-v1:l2:lsa";

/// Generate a fresh X25519 ephemeral keypair wrapped in `Drop`-zeroizing `SecretBytes<32>`.
pub fn generate_ephemeral_x25519() -> (SecretBytes<32>, [u8; 32]) {
    let secret = SecretBytes::<32>::random();
    let static_view = StaticSecret::from(*secret.as_bytes());
    let public = XPublic::from(&static_view).to_bytes();
    (secret, public)
}

/// Generate a non-zero random 64-bit value from `OsRng`.
pub fn random_nonzero_u64() -> u64 {
    loop {
        let mut buf = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        let v = u64::from_be_bytes(buf);
        if v != 0 {
            return v;
        }
    }
}

/// Perform an X25519 DH exchange with RFC 7748 constant-time all-zero rejection.
pub fn ephemeral_dh(
    secret: &SecretBytes<32>,
    peer_pub: &[u8; 32],
) -> Result<SecretBytes<32>, CoreError> {
    let s = StaticSecret::from(*secret.as_bytes());
    let pk = XPublic::from(*peer_pub);
    let mut raw = s.diffie_hellman(&pk).to_bytes();
    if rnet_asm::ct_eq_32(&raw, &[0u8; 32]) {
        rnet_asm::secure_zero(&mut raw);
        return Err(CoreError::WeakSharedSecret);
    }
    Ok(SecretBytes::take(&mut raw))
}

/// Build the unambiguous length-prefixed `peer_context` bound into stateless cookies.
pub fn build_cookie_context(
    responder_node_id: &NodeId,
    peer_locator: &str,
    client_nonce: u64,
    client_challenge: &[u8; 32],
    segment_id: u16,
) -> Vec<u8> {
    let loc_bytes = peer_locator.as_bytes();
    let mut ctx = Vec::with_capacity(32 + 4 + loc_bytes.len() + 8 + 32 + 2);
    ctx.extend_from_slice(responder_node_id.as_bytes());
    ctx.extend_from_slice(&(loc_bytes.len() as u32).to_be_bytes());
    ctx.extend_from_slice(loc_bytes);
    ctx.extend_from_slice(&client_nonce.to_be_bytes());
    ctx.extend_from_slice(client_challenge);
    ctx.extend_from_slice(&segment_id.to_be_bytes());
    ctx
}

/// Compute `transcript_1` covering the exact 26-byte `HandshakeInit` header and
/// all unsigned `HandshakeInit` payload fields.
pub fn compute_transcript_1(
    init_hdr_bytes: &[u8; L2_HEADER_LEN],
    init_payload: &HandshakeInitPayload,
) -> Result<[u8; 32], rnet_core::wire::WireError> {
    let unsigned = init_payload.encode_unsigned()?;
    let mut h = Sha256::new();
    h.update(L2_DOMAIN_TRANSCRIPT_1);
    h.update(init_hdr_bytes);
    h.update(unsigned);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Compute `transcript_2_pre` binding `transcript_1`, the exact 26-byte
/// `HandshakeResp` header (including `assigned_link_id` and `client_nonce`),
/// and the responder's public identity & ephemeral keys.
pub fn compute_transcript_2_pre(
    transcript_1: &[u8; 32],
    resp_hdr_bytes: &[u8; L2_HEADER_LEN],
    resp_node_id: &NodeId,
    resp_ed25519_pub: &[u8; 32],
    resp_x25519_pub: &[u8; 32],
    resp_ephemeral_pub: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(L2_DOMAIN_TRANSCRIPT_2);
    h.update(transcript_1);
    h.update(resp_hdr_bytes);
    h.update(resp_node_id.as_bytes());
    h.update(resp_ed25519_pub);
    h.update(resp_x25519_pub);
    h.update(resp_ephemeral_pub);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute `transcript_2_full` binding `transcript_2_pre` and `resp_confirm_mac`.
pub fn compute_transcript_2_full(
    transcript_2_pre: &[u8; 32],
    resp_confirm_mac: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(L2_DOMAIN_TRANSCRIPT_2_FULL);
    h.update(transcript_2_pre);
    h.update(resp_confirm_mac);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute `transcript_3` binding `transcript_2_full`, the exact 26-byte
/// `HandshakeFinish` header, and `init_confirm_mac`.
pub fn compute_transcript_3(
    transcript_2_full: &[u8; 32],
    fin_hdr_bytes: &[u8; L2_HEADER_LEN],
    init_confirm_mac: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(L2_DOMAIN_TRANSCRIPT_3);
    h.update(transcript_2_full);
    h.update(fin_hdr_bytes);
    h.update(init_confirm_mac);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Quad-DH key derivation outputs (all secrets zeroized on drop).
pub struct DerivedHandshakeKeys {
    pub session_master: SecretBytes<32>,
    pub resp_confirm_mac: [u8; 32],
    pub init_confirm_mac: SecretBytes<32>,
    pub transcript_2_full: [u8; 32],
}

impl fmt::Debug for DerivedHandshakeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedHandshakeKeys")
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

/// Perform responder-side Quad-DH (`ee || es || se || ss`) and derive
/// `session_master` + mutual confirmation MACs, immediately scrubbing raw DH IKM.
pub fn derive_keys_responder(
    resp_identity: &RnetIdentity,
    resp_ephemeral: &SecretBytes<32>,
    init_x25519_pub: &[u8; 32],
    init_ephemeral_pub: &[u8; 32],
    transcript_2_pre: &[u8; 32],
    link_id: LinkId,
) -> Result<DerivedHandshakeKeys, CoreError> {
    let dh1 = ephemeral_dh(resp_ephemeral, init_ephemeral_pub)?;
    let dh2 = ephemeral_dh(resp_ephemeral, init_x25519_pub)?;
    let dh3 = resp_identity.diffie_hellman(init_ephemeral_pub)?;
    let dh4 = resp_identity.diffie_hellman(init_x25519_pub)?;
    derive_from_quad_dh(&dh1, &dh2, &dh3, &dh4, transcript_2_pre, link_id)
}

/// Perform initiator-side Quad-DH (`ee || es || se || ss`) matching responder order.
pub fn derive_keys_initiator(
    init_identity: &RnetIdentity,
    init_ephemeral: &SecretBytes<32>,
    resp_x25519_pub: &[u8; 32],
    resp_ephemeral_pub: &[u8; 32],
    transcript_2_pre: &[u8; 32],
    link_id: LinkId,
) -> Result<DerivedHandshakeKeys, CoreError> {
    let dh1 = ephemeral_dh(init_ephemeral, resp_ephemeral_pub)?;
    let dh2 = init_identity.diffie_hellman(resp_ephemeral_pub)?;
    let dh3 = ephemeral_dh(init_ephemeral, resp_x25519_pub)?;
    let dh4 = init_identity.diffie_hellman(resp_x25519_pub)?;
    derive_from_quad_dh(&dh1, &dh2, &dh3, &dh4, transcript_2_pre, link_id)
}

fn derive_from_quad_dh(
    dh1: &SecretBytes<32>,
    dh2: &SecretBytes<32>,
    dh3: &SecretBytes<32>,
    dh4: &SecretBytes<32>,
    transcript_2_pre: &[u8; 32],
    link_id: LinkId,
) -> Result<DerivedHandshakeKeys, CoreError> {
    let mut ikm = [0u8; 128];
    ikm[0..32].copy_from_slice(dh1.as_bytes());
    ikm[32..64].copy_from_slice(dh2.as_bytes());
    ikm[64..96].copy_from_slice(dh3.as_bytes());
    ikm[96..128].copy_from_slice(dh4.as_bytes());

    let session_master_res = hkdf_derive::<32>(
        &ikm,
        transcript_2_pre,
        L2_DOMAIN_SESSION_MASTER,
        &link_id.to_be_bytes(),
    );
    rnet_asm::secure_zero(&mut ikm);
    let session_master = session_master_res?;

    let resp_confirm_mac = hmac_sha256_parts(
        session_master.as_bytes(),
        L2_DOMAIN_HS_RESP_MAC,
        &[transcript_2_pre],
    );
    let transcript_2_full = compute_transcript_2_full(transcript_2_pre, &resp_confirm_mac);
    let mut init_mac_raw = hmac_sha256_parts(
        session_master.as_bytes(),
        L2_DOMAIN_HS_FIN_MAC,
        &[&transcript_2_full],
    );
    let init_confirm_mac = SecretBytes::take(&mut init_mac_raw);

    Ok(DerivedHandshakeKeys {
        session_master,
        resp_confirm_mac,
        init_confirm_mac,
        transcript_2_full,
    })
}

/// Verify that `claimed_node_id == NodeId::from_ed25519_pub(ed25519_pub)` in
/// constant time (`SEC-L2-01`).
#[inline]
pub fn verify_node_id_binding(claimed_node_id: &NodeId, ed25519_pub: &[u8; 32]) -> bool {
    let derived = NodeId::from_ed25519_pub(ed25519_pub);
    derived.ct_eq(claimed_node_id)
}

/// Verify `HandshakeInit` signature against `init_ed25519_pub`.
pub fn verify_init_sig(
    init_hdr_bytes: &[u8; L2_HEADER_LEN],
    payload: &HandshakeInitPayload,
) -> Option<[u8; 32]> {
    let t1 = compute_transcript_1(init_hdr_bytes, payload).ok()?;
    if verify_sig(
        &payload.init_ed25519_pub,
        L2_DOMAIN_HS_INIT_SIG,
        &t1,
        &payload.init_sig,
    ) {
        Some(t1)
    } else {
        None
    }
}

/// Verify `HandshakeResp` signature against `resp_ed25519_pub`.
pub fn verify_resp_sig(
    transcript_1: &[u8; 32],
    resp_hdr_bytes: &[u8; L2_HEADER_LEN],
    payload: &HandshakeRespPayload,
) -> Option<([u8; 32], [u8; 32])> {
    let t2_pre = compute_transcript_2_pre(
        transcript_1,
        resp_hdr_bytes,
        &payload.resp_node_id,
        &payload.resp_ed25519_pub,
        &payload.resp_x25519_pub,
        &payload.resp_ephemeral_pub,
    );
    let t2_full = compute_transcript_2_full(&t2_pre, &payload.resp_confirm_mac);
    if verify_sig(
        &payload.resp_ed25519_pub,
        L2_DOMAIN_HS_RESP_SIG,
        &t2_full,
        &payload.resp_sig,
    ) {
        Some((t2_pre, t2_full))
    } else {
        None
    }
}

/// Verify `HandshakeFinish` confirmation MAC and Ed25519 signature.
pub fn verify_finish(
    init_ed25519_pub: &[u8; 32],
    transcript_2_full: &[u8; 32],
    expected_init_confirm_mac: &SecretBytes<32>,
    fin_hdr_bytes: &[u8; L2_HEADER_LEN],
    payload: &HandshakeFinishPayload,
) -> bool {
    if !rnet_asm::ct_eq_32(expected_init_confirm_mac.as_bytes(), &payload.init_confirm_mac) {
        return false;
    }
    let t3 = compute_transcript_3(transcript_2_full, fin_hdr_bytes, &payload.init_confirm_mac);
    verify_sig(init_ed25519_pub, L2_DOMAIN_HS_FIN_SIG, &t3, &payload.fin_sig)
}

/// State held by the initiator while waiting for `CookieReply` or `HandshakeResp`.
/// Ephemeral secret key is guaranteed to be scrubbed via `rnet_asm::secure_zero` on `Drop`.
pub struct PendingInitiator {
    pub iface: InterfaceId,
    pub peer_locator: String,
    pub expected_peer: Option<NodeId>,
    pub metric: u16,
    pub client_nonce: u64,
    pub client_challenge: [u8; 32],
    pub ephemeral_secret: SecretBytes<32>,
    pub ephemeral_pub: [u8; 32],
    pub cookie: Option<CookieToken>,
    pub transcript_1: Option<[u8; 32]>,
    pub created_tick: u64,
}

impl fmt::Debug for PendingInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInitiator")
            .field("iface", &self.iface)
            .field("peer_locator", &self.peer_locator)
            .field("expected_peer", &self.expected_peer)
            .field("client_nonce", &self.client_nonce)
            .field("has_cookie", &self.cookie.is_some())
            .field("ephemeral_secret", &"[REDACTED]")
            .finish()
    }
}

/// State held by the responder ONLY AFTER stateless cookie + `NodeId == H(Ed25519_pk)` +
/// `init_sig` verification succeed. Secrets scrubbed via `rnet_asm::secure_zero` on `Drop`.
pub struct PendingResponder {
    pub link_id: LinkId,
    pub client_nonce: u64,
    pub peer_locator: String,
    pub init_node_id: NodeId,
    pub init_ed25519_pub: [u8; 32],
    pub init_x25519_pub: [u8; 32],
    pub transcript_2_full: [u8; 32],
    pub session_master: SecretBytes<32>,
    pub expected_init_confirm_mac: SecretBytes<32>,
    pub created_tick: u64,
}

impl fmt::Debug for PendingResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingResponder")
            .field("link_id", &self.link_id)
            .field("peer_locator", &self.peer_locator)
            .field("init_node_id", &self.init_node_id)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

/// Helper to build a signed `HandshakeInit` wire frame (used by `L2Node` and tests).
#[allow(clippy::too_many_arguments)]
pub fn build_handshake_init_frame(
    identity: &RnetIdentity,
    client_nonce: u64,
    client_challenge: [u8; 32],
    cookie: CookieToken,
    segment_id: u16,
    ephemeral_pub: [u8; 32],
    expected_resp: NodeId,
) -> Result<(Vec<u8>, [u8; 32]), crate::error::L2Error> {
    let mut payload = HandshakeInitPayload {
        cookie_tag: cookie.tag,
        client_challenge,
        segment_id,
        init_node_id: identity.node_id(),
        init_ed25519_pub: identity.ed25519_pub(),
        init_x25519_pub: identity.x25519_pub(),
        init_ephemeral_pub: ephemeral_pub,
        expected_resp_node_id: expected_resp,
        init_sig: [0u8; 64],
    };
    let hdr = L2Header {
        ftype: crate::wire::FrameType::HandshakeInit,
        flags: crate::wire::FLAG_NONE,
        hop_limit: 1,
        link_id: LinkId(client_nonce),
        seq: cookie.epoch.0,
        payload_len: crate::wire::HANDSHAKE_INIT_PAYLOAD_LEN as u16,
    };
    let hdr_bytes = hdr.to_bytes()?;
    let t1 = compute_transcript_1(&hdr_bytes, &payload)?;
    payload.init_sig = identity.sign(L2_DOMAIN_HS_INIT_SIG, &t1)?;
    let encoded_payload = payload.encode()?;
    let frame = hdr.encode_frame(&encoded_payload)?;
    Ok((frame, t1))
}
