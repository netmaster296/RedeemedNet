//! RedeemedNet core foundation crate (`#![forbid(unsafe_code)]`).
//!
//! Provides zero-panic, zero-circular-dependency primitives shared by all
//! RedeemedNet layers (`rnet-l2`, `rnet-l3`, `rnet-name`, `rnet-app`, `rnet-stack`):
//! - Strongly typed network identifiers (`NodeId`, `AsId`, `LinkId`, `InterfaceId`, `Epoch`, `JurisdictionTag`) and canonical wire `magic` constants.
//! - Cryptographic identities (`RnetIdentity`) with `Ed25519` + `X25519`, `newnet` conversion, `Drop` zeroization, and strict `0600`/`icacls` keyfile I/O.
//! - Domain-separated HKDF/HMAC/AEAD, encrypted-at-rest containers, and a one-way forward-secret directional `ForwardSecretRatchet`.
//! - Strict bounded big-endian `WireReader` / `WireWriter`.
//! - RFC 6479 style 256-bit `ReplayWindow256` and rotating M127+HMAC `CookieEngine`.
//! - Clean cross-layer traits in `traits`.

#![forbid(unsafe_code)]

pub mod cookie;
pub mod crypto;
pub mod identity;
pub mod replay;
pub mod traits;
pub mod types;
pub mod wire;

pub use cookie::{
    verify_anti_amplification, CookieEngine, CookieToken, COOKIE_TOKEN_LEN, MIN_INIT_PROBE_LEN,
};
pub use crypto::{
    aead_open, aead_seal, build_nonce_96, hkdf_derive, hmac_sha256_parts, open_at_rest,
    seal_at_rest, CoreError, ForwardSecretRatchet, SecretBytes, AT_REST_HEADER_LEN,
    DEFAULT_RATCHET_INTERVAL, MAX_EPOCH_SKIP,
};
pub use identity::{
    is_valid_label, newnet_compat_node_id, unix_mode_is_too_open, verify_newnet_cert,
    verify_newnet_handover, verify_sig, IdentityFileError, RnetIdentity, KEYFILE_TAG,
};
pub use replay::ReplayWindow256;
pub use traits::{
    AppRequest, AppResponse, AppService, LinkFrame, LinkLayer, NameResolver, PathNetworkLayer,
    PathPacket, PathPolicy, ResolvedRecord, SessionDatagram, SessionTransport, UnderlayCarrier,
    UnderlayPacket,
};
pub use types::{magic, AsId, Epoch, InterfaceId, JurisdictionTag, LinkId, NodeId};
pub use wire::{WireError, WireReader, WireWriter};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch_dir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "rnet_core_test_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn sec_core_01_domain_separation_and_node_id() {
        let ikm = [0x42u8; 32];
        let k1 = hkdf_derive::<32>(&ikm, b"s", b"rnet-v1:l2:tx", b"ctx").unwrap();
        let k2 = hkdf_derive::<32>(&ikm, b"s", b"rnet-v1:l2:rx", b"ctx").unwrap();
        let k3 = hkdf_derive::<32>(&ikm, b"s", b"rnet-v1:l3:tx", b"ctx").unwrap();
        assert!(!k1.ct_eq(&k2));
        assert!(!k1.ct_eq(&k3));
        assert!(!k2.ct_eq(&k3));

        // Ambiguous concatenation cannot collide in length-prefixed HMAC
        let m1 = hmac_sha256_parts(&ikm, b"rnet-v1:l2:mac", &[b"ab", b"c"]);
        let m2 = hmac_sha256_parts(&ikm, b"rnet-v1:l2:mac", &[b"a", b"bc"]);
        assert_ne!(m1, m2);

        // Signature domain separation
        let id = RnetIdentity::from_seed(7);
        let sig = id.sign(b"rnet-v1:l3:pcb", b"payload").unwrap();
        assert!(verify_sig(&id.ed25519_pub(), b"rnet-v1:l3:pcb", b"payload", &sig));
        assert!(!verify_sig(&id.ed25519_pub(), b"rnet-v1:l2:frame", b"payload", &sig));
        assert!(!verify_sig(&id.ed25519_pub(), b"rnet-v1:l3:pcb", b"tampered", &sig));

        // NodeId hex round-trip
        let parsed = NodeId::from_hex(&id.node_id().to_string()).unwrap();
        assert!(parsed.ct_eq(&id.node_id()));
    }

    #[test]
    fn sec_core_02_03_07_forward_secret_ratchet_aad_replay_and_at_rest() {
        let shared = [0x99u8; 32];
        let ctx = b"rnet-v1:test:transcript-hash";
        let mut alice = ForwardSecretRatchet::new(&shared, ctx, true, 10).unwrap();
        let mut bob = ForwardSecretRatchet::new(&shared, ctx, false, 10).unwrap();
        assert!(ForwardSecretRatchet::new(&shared, ctx, true, 0).is_err());

        // Directional separation: Alice cannot decrypt her own frame (self-reflection blocked!)
        let (seq0, ct0) = alice.seal_frame(b"hdr:0", b"hello bob").unwrap();
        assert_eq!(seq0, 0);
        assert_eq!(alice.open_frame(seq0, b"hdr:0", &ct0), Err(CoreError::AuthFailed));

        // SEC-CORE-03: 1-bit AAD header flip fails with ZERO replay/epoch state mutation!
        assert_eq!(bob.open_frame(seq0, b"hdr:1", &ct0), Err(CoreError::AuthFailed));
        // Forged high-seq packet must NOT advance Bob's window or epoch!
        assert_eq!(bob.open_frame(55, b"hdr:55", &ct0), Err(CoreError::AuthFailed));
        assert_eq!(bob.rx_epoch(), 0);

        // Authentic packet still succeeds after forged probes!
        assert_eq!(bob.open_frame(seq0, b"hdr:0", &ct0).unwrap(), b"hello bob");
        // Verbatim replay rejected!
        assert_eq!(bob.open_frame(seq0, b"hdr:0", &ct0), Err(CoreError::ReplayRejected));

        // Advance across 3 epochs (0 -> 1 -> 2): capture an epoch 0 packet undelivered
        let (held_ep0_seq, held_ep0_ct) = alice.seal_frame(b"hdr:held0", b"secret-epoch-0").unwrap();
        for i in 2..25u64 {
            let aad = format!("hdr:{i}");
            let (s, ct) = alice.seal_frame(aad.as_bytes(), b"tick").unwrap();
            assert_eq!(s, i);
            assert_eq!(bob.open_frame(s, aad.as_bytes(), &ct).unwrap(), b"tick");
        }
        assert_eq!(bob.rx_epoch(), 2);
        // Forward secrecy: epoch 0 key has been scrubbed and is permanently unrecoverable!
        assert_eq!(
            bob.open_frame(held_ep0_seq, b"hdr:held0", &held_ep0_ct),
            Err(CoreError::EpochOutOfRange)
        );

        // Out-of-order grace-epoch delivery (1 epoch back) works once, then replay rejected
        let (ep2_seq, ep2_ct) = alice.seal_frame(b"hdr:e2", b"grace-pkt").unwrap(); // seq 25 (epoch 2)
        // Advance Alice & Bob into epoch 3 (seq 30)
        for i in 26..=30u64 {
            let aad = format!("hdr:{i}");
            let (s, ct) = alice.seal_frame(aad.as_bytes(), b"adv").unwrap();
            assert_eq!(bob.open_frame(s, aad.as_bytes(), &ct).unwrap(), b"adv");
        }
        assert_eq!(bob.rx_epoch(), 3);
        assert_eq!(bob.open_frame(ep2_seq, b"hdr:e2", &ep2_ct).unwrap(), b"grace-pkt");
        assert_eq!(bob.open_frame(ep2_seq, b"hdr:e2", &ep2_ct), Err(CoreError::ReplayRejected));

        // Encrypted-at-rest envelope: random salt+nonce, AAD-bound, tamper rejected
        let mk = [0x77u8; 32];
        let b1 = seal_at_rest(&mk, b"rnet-v1:core:vault", b"slot-1", b"top-secret-key").unwrap();
        let b2 = seal_at_rest(&mk, b"rnet-v1:core:vault", b"slot-1", b"top-secret-key").unwrap();
        assert_ne!(b1, b2, "fresh CSPRNG salt+nonce must randomize ciphertexts");
        assert!(
            !b1.windows(14).any(|w| w == b"top-secret-key"),
            "plaintext must not appear in encrypted blob"
        );
        assert_eq!(
            open_at_rest(&mk, b"rnet-v1:core:vault", b"slot-1", &b1).unwrap(),
            b"top-secret-key"
        );
        assert_eq!(
            open_at_rest(&mk, b"rnet-v1:core:vault", b"slot-2", &b1),
            Err(CoreError::AuthFailed)
        );
        let mut tampered = b1.clone();
        tampered[10] ^= 0x01; // flip salt byte (header AAD)
        assert_eq!(
            open_at_rest(&mk, b"rnet-v1:core:vault", b"slot-1", &tampered),
            Err(CoreError::AuthFailed)
        );
    }

    #[test]
    fn sec_core_04_bounded_zero_panic_wire_reader_writer() {
        let id = NodeId::from_ed25519_pub(&[0x11; 32]);
        let mut w = WireWriter::with_max_len(128);
        w.write_magic(magic::MAGIC_L3).unwrap();
        w.write_u8(magic::PROTOCOL_VERSION).unwrap();
        w.write_node_id(&id).unwrap();
        w.write_as_id(AsId(64512)).unwrap();
        w.write_link_id(LinkId(0xDEAD_BEEF_CAFE_BABE)).unwrap();
        w.write_interface_id(InterfaceId(7)).unwrap();
        w.write_epoch(Epoch(42)).unwrap();
        w.write_jurisdiction(JurisdictionTag::US).unwrap();
        w.write_str_u16("edge.rnet").unwrap();
        let bytes = w.into_vec();

        let mut r = WireReader::new(&bytes);
        r.expect_magic(magic::MAGIC_L3).unwrap();
        assert_eq!(r.read_u8().unwrap(), magic::PROTOCOL_VERSION);
        assert_eq!(r.read_node_id().unwrap(), id);
        assert_eq!(r.read_as_id().unwrap(), AsId(64512));
        assert_eq!(r.read_link_id().unwrap(), LinkId(0xDEAD_BEEF_CAFE_BABE));
        assert_eq!(r.read_interface_id().unwrap(), InterfaceId(7));
        assert_eq!(r.read_epoch().unwrap(), Epoch(42));
        assert_eq!(r.read_jurisdiction().unwrap(), JurisdictionTag::US);
        assert_eq!(r.read_str_u16(64).unwrap(), "edge.rnet");
        r.finish().unwrap();

        // Every truncated prefix must return Err with zero panics
        for cut in 0..bytes.len() {
            let mut r = WireReader::new(&bytes[..cut]);
            let parsed = (|| -> Result<(), WireError> {
                r.expect_magic(magic::MAGIC_L3)?;
                let _ = r.read_u8()?;
                let _ = r.read_node_id()?;
                let _ = r.read_as_id()?;
                let _ = r.read_link_id()?;
                let _ = r.read_interface_id()?;
                let _ = r.read_epoch()?;
                let _ = r.read_jurisdiction()?;
                let _ = r.read_str_u16(64)?;
                r.finish()
            })();
            assert!(parsed.is_err(), "truncated prefix len={cut} unexpectedly succeeded");
        }

        // Trailing garbage rejected by finish()
        let mut extra = bytes.clone();
        extra.push(0xFF);
        let mut r = WireReader::new(&extra);
        r.read_bytes(bytes.len()).unwrap();
        assert_eq!(r.finish(), Err(WireError::TrailingBytes(1)));

        // Malicious u32::MAX length prefix rejected before allocation
        let hostile = [0xFFu8, 0xFF, 0xFF, 0xFF, 0x01, 0x02];
        let mut hr = WireReader::new(&hostile);
        assert!(matches!(
            hr.read_len_prefixed_u32(4096),
            Err(WireError::LengthLimitExceeded { .. })
        ));

        // Writer hard capacity enforcement
        let mut small = WireWriter::with_max_len(4);
        assert!(matches!(
            small.write_bytes(&[0u8; 5]),
            Err(WireError::BufferOverflow { .. })
        ));

        // Deterministic 500-input malformed fuzz corpus (zero panics, bounded RAM)
        let mut st = 0xCAFE_BABE_1234_5678u64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for case in 0..500usize {
            let len = (next() as usize) % 257;
            let mut fuzz = vec![0u8; len];
            for b in fuzz.iter_mut() {
                *b = (next() & 0xFF) as u8;
            }
            if case % 5 == 0 && len >= 4 {
                // Inject u32::MAX / huge length prefix at offset 0
                fuzz[..4].copy_from_slice(&u32::MAX.to_be_bytes());
            } else if case % 5 == 1 && len >= 2 {
                fuzz[..2].copy_from_slice(&u16::MAX.to_be_bytes());
            }
            let mut fr = WireReader::new(&fuzz);
            let _ = fr.read_len_prefixed_u32(64);
            let mut fr2 = WireReader::new(&fuzz);
            let _ = fr2.read_len_prefixed_u16(64);
            let _ = fr2.read_str_u16(64);
            let _ = fr2.read_node_id();
            let _ = fr2.read_u64();
            let _ = fr2.finish();
        }
    }

    #[test]
    fn sec_core_05_06_identity_newnet_binding_redaction_and_keyfile_acls() {
        let a = RnetIdentity::generate();
        let b = RnetIdentity::generate();
        assert_ne!(a.node_id(), b.node_id());

        // Redacted Debug must never leak private key hex
        let dbg_id = format!("{a:?}");
        assert!(dbg_id.contains("[REDACTED]"));
        let sec = SecretBytes::new([0xABu8; 32]);
        let dbg_sec = format!("{sec:?}");
        assert!(dbg_sec.contains("[REDACTED]"));
        assert!(!dbg_sec.contains("abab"));

        // DH symmetry & low-order all-zero public key rejection (RFC 7748)
        let ss_ab = a.diffie_hellman(&b.x25519_pub()).unwrap();
        let ss_ba = b.diffie_hellman(&a.x25519_pub()).unwrap();
        assert!(ss_ab.ct_eq(&ss_ba));
        assert_eq!(a.diffie_hellman(&[0u8; 32]), Err(CoreError::WeakSharedSecret));

        // Exact key preservation across newnet::identity::Identity & certs/handovers
        let nn = a.to_newnet_identity();
        let roundtrip = RnetIdentity::from_newnet_identity(&nn);
        assert_eq!(roundtrip.node_id(), a.node_id());
        assert_eq!(roundtrip.ed25519_pub(), a.ed25519_pub());
        assert_eq!(roundtrip.x25519_pub(), a.x25519_pub());

        let cert = a.make_newnet_cert(2_000);
        let info = verify_newnet_cert(&a.ed25519_pub(), &cert, 1_500).unwrap();
        assert_eq!(info.x25519, a.x25519_pub());
        assert!(verify_newnet_cert(&a.ed25519_pub(), &cert, 2_001).is_err());

        let ho = a.make_newnet_handover(&b, 3_000);
        let hi = verify_newnet_handover(&a.ed25519_pub(), &ho, 1_500).unwrap();
        assert_eq!(hi.new_ed, b.ed25519_pub());
        assert_eq!(hi.new_x25519, b.x25519_pub());

        // Unix permission mask check (tested on all OSes)
        assert!(!unix_mode_is_too_open(0o600));
        assert!(!unix_mode_is_too_open(0o400));
        for bad_mode in [0o640u32, 0o604, 0o644, 0o660, 0o666, 0o777] {
            assert!(unix_mode_is_too_open(bad_mode));
        }

        // Strict keyfile save/load & overwrite refusal
        let dir = scratch_dir("keyfile");
        let kp = dir.join("node.key");
        a.save_keyfile_new(&kp, "edge-node-01").unwrap();
        assert_eq!(
            b.save_keyfile_new(&kp, "edge-node-01"),
            Err(IdentityFileError::Exists)
        );
        let (lbl, loaded) = RnetIdentity::load_keyfile(&kp).unwrap();
        assert_eq!(lbl, "edge-node-01");
        assert_eq!(loaded.node_id(), a.node_id());
        assert_eq!(loaded.x25519_pub(), a.x25519_pub());

        // Oversized (> 512B) keyfile rejected cleanly via bounded Read::take without full read
        let big_kp = dir.join("oversized.key");
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&big_kp).unwrap();
            std::io::Write::write_all(&mut f, &vec![b'a'; 8192]).unwrap();
        }
        assert_eq!(
            RnetIdentity::load_keyfile(&big_kp).unwrap_err(),
            IdentityFileError::BadFormat
        );

        // Partial-parse failure (valid ed line, malformed x line) rejected cleanly
        let partial_kp = dir.join("partial.key");
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&partial_kp).unwrap();
            let body = format!(
                "{KEYFILE_TAG}\nedge-node-02\n{}\nnot-valid-hex\n",
                "ab".repeat(32)
            );
            std::io::Write::write_all(&mut f, body.as_bytes()).unwrap();
        }
        assert_eq!(
            RnetIdentity::load_keyfile(&partial_kp).unwrap_err(),
            IdentityFileError::BadFormat
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&kp).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            std::fs::set_permissions(&kp, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                RnetIdentity::load_keyfile(&kp).unwrap_err(),
                IdentityFileError::PermissionsTooOpen
            );
            std::fs::set_permissions(&kp, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[cfg(windows)]
        {
            let out = std::process::Command::new("icacls").arg(&kp).output().unwrap();
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            let path_s = kp.to_string_lossy();
            let after_path = stdout
                .find(path_s.as_ref())
                .map(|i| &stdout[i + path_s.len()..])
                .unwrap_or(&stdout)
                .to_ascii_lowercase();
            for banned in ["everyone", "builtin\\users", "authenticated users"] {
                assert!(
                    !after_path.contains(banned),
                    "keyfile ACL still grants {banned}: {after_path}"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec_core_07_replay_window_256_and_stateless_cookie_engine() {
        // ReplayWindow256 exhaustive boundary checks
        let mut w = ReplayWindow256::new();
        assert!(w.check(0));
        assert!(w.accept(0));
        assert!(!w.check(0));
        assert!(!w.accept(0));

        // Jump across 64/128/192 word boundaries
        for s in [63u64, 64, 65, 128, 192, 300] {
            assert!(w.accept(s), "failed to accept seq {s}");
            assert!(!w.accept(s), "duplicate seq {s} accepted");
        }
        // Highest is 300 -> seq 45 (diff 255) is inside window; seq 44 (diff 256) is stale!
        assert!(w.check(45));
        assert!(w.accept(45));
        assert!(!w.accept(45));
        assert!(!w.check(44));
        assert!(!w.accept(44));
        // Out-of-order inside window (seq 299)
        assert!(w.accept(299));
        assert!(!w.accept(299));
        // Jump > 256 clears window cleanly
        assert!(w.accept(1_000));
        assert!(!w.check(744)); // diff = 256
        assert!(w.check(745));  // diff = 255

        // CookieEngine: distinct current/previous on from_seed, rotation grace, domain/peer binding
        let mut eng = CookieEngine::from_seed([0x33u8; 32], Epoch(10));
        let tok_e10 = eng.issue(b"rnet-v1:l2:cookie", b"198.51.100.10:19001");
        assert_eq!(tok_e10.epoch, Epoch(10));
        assert!(eng.verify(b"rnet-v1:l2:cookie", b"198.51.100.10:19001", &tok_e10));
        // Cross-domain and cross-peer replay rejected!
        assert!(!eng.verify(b"rnet-v1:l3:cookie", b"198.51.100.10:19001", &tok_e10));
        assert!(!eng.verify(b"rnet-v1:l2:cookie", b"198.51.100.99:19001", &tok_e10));
        // 1-bit tag tamper rejected!
        let mut bad_tok = tok_e10;
        bad_tok.tag[7] ^= 0x80;
        assert!(!eng.verify(b"rnet-v1:l2:cookie", b"198.51.100.10:19001", &bad_tok));
        // Forging an epoch-9 cookie using current tag must fail (current != previous!)
        let forged_prev = CookieToken {
            epoch: Epoch(9),
            tag: tok_e10.tag,
        };
        assert!(!eng.verify(b"rnet-v1:l2:cookie", b"198.51.100.10:19001", &forged_prev));

        // Rotate once: epoch 10 stays valid in 1-epoch grace window
        eng.rotate_deterministic();
        assert_eq!(eng.current_epoch(), Epoch(11));
        assert!(eng.verify(b"rnet-v1:l2:cookie", b"198.51.100.10:19001", &tok_e10));
        let tok_e11 = eng.issue(b"rnet-v1:l2:cookie", b"198.51.100.10:19001");
        assert!(eng.verify(b"rnet-v1:l2:cookie", b"198.51.100.10:19001", &tok_e11));

        // Rotate again: epoch 10 is evicted and scrubbed!
        eng.rotate();
        assert_eq!(eng.current_epoch(), Epoch(12));
        assert!(!eng.verify(b"rnet-v1:l2:cookie", b"198.51.100.10:19001", &tok_e10));
        assert!(eng.verify(b"rnet-v1:l2:cookie", b"198.51.100.10:19001", &tok_e11));

        // Anti-amplification ratio check
        assert!(!verify_anti_amplification(64, 40));
        assert!(verify_anti_amplification(MIN_INIT_PROBE_LEN, 40));
        assert!(!verify_anti_amplification(MIN_INIT_PROBE_LEN, 60));

        // Epoch(u64::MAX) exhaustion boundary: must fail closed instead of saturating/reusing
        let mut max_eng = CookieEngine::from_seed([0x88u8; 32], Epoch(u64::MAX - 1));
        let tok_prev = max_eng.issue(b"rnet-v1:l2:cookie", b"peer");
        assert_eq!(max_eng.try_rotate_deterministic(), Ok(Epoch(u64::MAX)));
        assert!(!max_eng.is_exhausted());
        assert!(max_eng.verify(b"rnet-v1:l2:cookie", b"peer", &tok_prev));
        let tok_max = max_eng.issue(b"rnet-v1:l2:cookie", b"peer");
        assert!(max_eng.verify(b"rnet-v1:l2:cookie", b"peer", &tok_max));

        // Rotating past u64::MAX enters fail-closed exhausted state & scrubs keys
        assert_eq!(
            max_eng.try_rotate_deterministic(),
            Err(CoreError::NonceExhausted)
        );
        assert!(max_eng.is_exhausted());
        assert!(!max_eng.verify(b"rnet-v1:l2:cookie", b"peer", &tok_max));
        assert!(!max_eng.verify(b"rnet-v1:l2:cookie", b"peer", &tok_prev));
        let decoy = max_eng.issue(b"rnet-v1:l2:cookie", b"peer");
        assert!(!max_eng.verify(b"rnet-v1:l2:cookie", b"peer", &decoy));
    }
}
