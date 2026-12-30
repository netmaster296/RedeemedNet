//! RedeemedNet Layer 5.5 Sovereign Naming & Zero-CA Trust (`rnet-name`).
//!
//! Replaces DNS, DNSSEC, and X.509 WebPKI Certificate Authorities with:
//! - Self-certifying Ed25519 zones (`ZoneKey`), local petname anchors (`PetnameTable`),
//!   and cryptographic subzone delegation (`DelegationRecord`).
//! - Blinded one-way DHT storage keys + ChaCha20-Poly1305 AEAD record boxes (`SEC-NAME-01`).
//! - Unified atomic signed records (`NameRecord` + `SignedNameRecord`) enforcing strict
//!   Ed25519 verification, `inception <= now <= expiration`, and monotonic version floors (`SEC-NAME-02`).
//! - 256-bit Sparse Merkle Tree (`SparseMerkleTree`), RFC 6962 STH log consistency proofs,
//!   and strict-majority witness quorum co-signed `SignedTreeHead` anti-equivocation (`SEC-NAME-03`).
//! - Authenticated S/Kademlia DHT (`DhtNode`, `DhtCluster`) using `rnet_asm::kademlia_bucket_index`
//!   and `rnet_asm::xor_distance_cmp` with signed RPC challenges, AS/subnet diversity caps,
//!   ping-before-evict, and node-disjoint lookup paths (`SEC-NAME-04`).
//! - Opt-in hardened legacy RFC 1035 `:53` UDP / DoH compatibility bridge disabled by default (`SEC-NAME-05`).

#![forbid(unsafe_code)]

pub mod dht;
pub mod dnsd;
pub mod error;
pub mod legacy_dns;
pub mod record;
pub mod resolver;
pub mod smt;

pub use dht::{
    hash_peer_metadata, rpc_payload_digest_empty, rpc_payload_digest_find_value,
    rpc_payload_digest_store, BucketInsertResult, DhtCluster, DhtConfig, DhtNode, DhtNodeBehavior,
    DhtRpcMessage, DisjointLookupResult, PeerInfo, RoutingTable, RpcChallenge,
    RpcChallengeResponse, RpcOpTag, CHALLENGE_TTL_SECS, DEFAULT_K, MAX_BOXES_PER_RPC,
    MAX_PEERS_PER_RPC, MAX_PENDING_CHALLENGES, MAX_PENDING_CHALLENGES_PER_PEER, MAX_RPC_WIRE_LEN,
};
pub use dnsd::{
    generate_dnsd_keydir, is_rnet_fqdn, load_dnsd_keydir, load_zone_file, parse_zone_file,
    run_dnsd_blocking, spawn_dnsd_server, validate_bind_addr, DnsdConfig, DnsdEngine, DnsdHandle,
    DnsdKeySet, DnsdStats, SourceRateLimiter, ZoneFileEntry, DEFAULT_DNSD_BIND,
    DEFAULT_RATE_BURST, DEFAULT_RATE_REFILL_PER_SEC, DEFAULT_RECORD_TTL_SECS,
    DEFAULT_RECORD_VALIDITY_SECS, DEFAULT_REFRESH_BEFORE_EXPIRY_SECS, MAX_RATE_LIMIT_CLIENTS,
    MAX_ZONE_FILE_BYTES, MAX_ZONE_FILE_ENTRIES, RNET_TLD,
};
pub use error::{NameError, WireRpcErrorCode};
pub use legacy_dns::{
    build_dns_query, build_refused_response, encode_dns_name, parse_dns_message, parse_dns_name,
    DnsHeader, DnsMessage, DnsParseError, DnsQuestion, DnsRecord, LegacyDnsConfig, LegacyDnsStub,
    LegacyTxtFormat, DNS_HEADER_LEN, FLAG_OPCODE_MASK, FLAG_QR, FLAG_RD, FLAG_TC,
    MAX_DNS_INPUT_BYTES, MAX_POINTER_JUMPS, MAX_QDCOUNT, MAX_RR_TOTAL, QCLASS_IN, QTYPE_A,
    QTYPE_AAAA, QTYPE_ANY, QTYPE_AXFR, QTYPE_IXFR, QTYPE_OPT, QTYPE_TXT, RCODE_FORMERR,
    RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, RFC1035_MAX_LABEL_LEN,
    RFC1035_MAX_NAME_LEN,
};
pub use record::{
    derive_box_key, derive_sth_storage_key, derive_storage_key, hash_label, normalize_label,
    normalize_name, DelegationRecord, EncryptedRecordBox, NameRecord, SignedDelegationRecord,
    SignedNameRecord, ZoneEntry, ZoneKey, APEX_LABEL, MAX_CAPABILITIES, MAX_CAPABILITY_LEN,
    MAX_DELEGATION_DEPTH, MAX_ENCRYPTED_BOX_LEN, MAX_LABEL_LEN, MAX_LOCATOR_HINT_LEN,
    MAX_NAME_LEN,
};
pub use resolver::{
    PetnameAnchor, PetnameTable, SovereignResolver, ZoneAuthority, MAX_PETNAMES, MAX_PINNED_ZONES,
    MAX_VERSION_FLOORS, MAX_WIRE_TRANSCRIPT_FRAMES, MAX_ZONE_ENTRIES,
};
pub use rnet_core::magic::MAGIC_NAME;
pub use smt::{
    smt_empty_leaf_hash, smt_leaf_hash, smt_node_hash, sth_log_leaf_hash, verify_sth_consistency,
    ConsistencyProof, EquivocationEvidence, SignedRecordBundle, SignedTreeHead, SmtProof,
    SparseMerkleTree, SthLog, WitnessNode, WitnessPolicy, WitnessSignature,
    MAX_CONSISTENCY_PROOF_LEN, MAX_SMT_DEPTH, MAX_STH_LOG_LEAVES, MAX_WITNESSES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Naive bottom-up level-by-level 256-bit SMT reference computing the exact mathematical
    /// root for differential verification against our compressed `SparseMerkleTree`.
    fn naive_smt_root(entries: &BTreeMap<[u8; 32], [u8; 32]>) -> [u8; 32] {
        let mut defaults = [[0u8; 32]; 257];
        defaults[0] = smt_empty_leaf_hash();
        for h in 1..=256 {
            defaults[h] = smt_node_hash(h as u16, &defaults[h - 1], &defaults[h - 1]);
        }

        // Map (prefix_bytes_masked) -> hash at current depth (start at depth 256 = leaves).
        let mut level: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
        for (k, v) in entries {
            level.insert(*k, smt_leaf_hash(k, v));
        }

        for h in 0..256usize {
            let bit_idx = (255 - h) as u32;
            let byte_i = (bit_idx >> 3) as usize;
            let mask = 1u8 << (7 - (bit_idx & 7));

            let mut parents: BTreeMap<[u8; 32], (Option<[u8; 32]>, Option<[u8; 32]>)> =
                BTreeMap::new();
            for (k, hash) in level {
                let is_right = (k[byte_i] & mask) != 0;
                let mut parent_key = k;
                parent_key[byte_i] &= !mask;
                let slot = parents.entry(parent_key).or_insert((None, None));
                if is_right {
                    slot.1 = Some(hash);
                } else {
                    slot.0 = Some(hash);
                }
            }

            let mut next_level = BTreeMap::new();
            for (pk, (l_opt, r_opt)) in parents {
                let l = l_opt.unwrap_or(defaults[h]);
                let r = r_opt.unwrap_or(defaults[h]);
                next_level.insert(pk, smt_node_hash((h + 1) as u16, &l, &r));
            }
            level = next_level;
        }

        level
            .get(&[0u8; 32])
            .copied()
            .unwrap_or(defaults[256])
    }

    #[test]
    fn smt_differential_parity_with_uncompressed_reference() {
        let mut smt = SparseMerkleTree::new();
        let mut reference = BTreeMap::new();

        // Empty tree parity
        assert_eq!(smt.root(), naive_smt_root(&reference));

        // Edge keys: 0, 1, sharing 255 leading bits, sharing 128 leading bits, and 40 hashed keys
        let mut keys: Vec<[u8; 32]> = vec![
            [0x00; 32],
            {
                let mut k = [0x00; 32];
                k[31] = 0x01; // shares 255 leading bits with [0x00; 32]!
                k
            },
            {
                let mut k = [0x00; 32];
                k[31] = 0x02; // shares 254 leading bits!
                k
            },
            {
                let mut k = [0x00; 32];
                k[16] = 0x80; // shares 128 leading bits!
                k
            },
            [0xFF; 32],
        ];
        for i in 0..40u32 {
            keys.push(*blake3::hash(&i.to_be_bytes()).as_bytes());
        }

        for (idx, k) in keys.iter().enumerate() {
            let v = *blake3::hash(&(idx as u64 + 1000).to_be_bytes()).as_bytes();
            smt.update(*k, v);
            reference.insert(*k, v);
            assert_eq!(
                smt.root(),
                naive_smt_root(&reference),
                "SMT root diverged from naive uncompressed reference at insert {idx}"
            );
        }

        // Update existing key in place and verify parity + all proofs
        let updated_v = *blake3::hash(b"updated-value").as_bytes();
        smt.update(keys[0], updated_v);
        reference.insert(keys[0], updated_v);
        assert_eq!(smt.root(), naive_smt_root(&reference));

        let root = smt.root();
        for (k, v) in &reference {
            let proof = smt.prove_inclusion(k).unwrap();
            proof.verify(&root, k, v).unwrap();
            let encoded = proof.encode().unwrap();
            let decoded = SmtProof::decode(&encoded).unwrap();
            assert_eq!(decoded, proof);
            decoded.verify(&root, k, v).unwrap();
        }
    }

    #[test]
    fn sth_log_rfc6962_consistency_exhaustive_pairs() {
        let mut log = SthLog::new();
        let mut roots = Vec::new();
        for i in 1..=33u64 {
            let leaf = *blake3::hash(&i.to_be_bytes()).as_bytes();
            let r = log.append(leaf);
            roots.push(r);

            // Verify tip inclusion proof for every size 1..=33 (`[FINDING-NAME-1]`)
            let tip_proof = log.prove_tip_inclusion().unwrap();
            assert_eq!(tip_proof.len(), (i - 1).count_ones() as usize);
            SthLog::verify_tip_inclusion(i, &leaf, &r, &tip_proof).unwrap();
            // Wrong tip leaf must fail!
            let mut wrong_leaf = leaf;
            wrong_leaf[0] ^= 0x01;
            assert_eq!(
                SthLog::verify_tip_inclusion(i, &wrong_leaf, &r, &tip_proof),
                Err(NameError::InvalidSmtProof)
            );
        }

        for m in 1..=33u64 {
            for n in m..=33u64 {
                let proof = log.prove_consistency(m, n).unwrap();
                proof
                    .verify(m, n, &roots[(m - 1) as usize], &roots[(n - 1) as usize])
                    .unwrap_or_else(|e| panic!("consistency ({m} -> {n}) failed: {e}"));

                let enc = proof.encode().unwrap();
                let dec = ConsistencyProof::decode(&enc).unwrap();
                assert_eq!(dec, proof);

                // Flipping any proof hash must fail verification
                if !proof.path.is_empty() {
                    let mut bad = proof.clone();
                    bad.path[0][0] ^= 0x01;
                    assert_eq!(
                        bad.verify(m, n, &roots[(m - 1) as usize], &roots[(n - 1) as usize]),
                        Err(NameError::EquivocationDetected)
                    );
                }
            }
        }
    }
}
