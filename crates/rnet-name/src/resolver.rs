//! Sovereign zero-CA naming resolver (`SovereignResolver`), petname anchor table
//! (`PetnameTable`), and zone publisher (`ZoneAuthority`) implementing
//! `rnet_core::traits::NameResolver` (`SEC-NAME-01..04`).

use core::fmt;
use std::collections::BTreeMap;

use rand::RngCore;
use rnet_core::traits::{NameResolver, ResolvedRecord};
use rnet_core::{AsId, Epoch, NodeId, RnetIdentity};

use crate::dht::DhtCluster;
use crate::error::NameError;
use crate::record::{
    derive_storage_key, hash_label, normalize_label, normalize_name, DelegationRecord,
    EncryptedRecordBox, NameRecord, SignedDelegationRecord, SignedNameRecord, ZoneEntry, ZoneKey,
    APEX_LABEL, MAX_DELEGATION_DEPTH,
};
use crate::smt::{
    verify_sth_consistency, ConsistencyProof, EquivocationEvidence, SignedRecordBundle,
    SignedTreeHead, SparseMerkleTree, SthLog, WitnessNode, WitnessPolicy, MAX_STH_LOG_LEAVES,
};

/// Hard cap on local petname anchors to prevent unbounded memory growth.
pub const MAX_PETNAMES: usize = 4_096;
/// Hard cap on tracked monotonic version floors (inserted ONLY after full cryptographic verification).
pub const MAX_VERSION_FLOORS: usize = 16_384;
/// Hard cap on entries held by a single `ZoneAuthority`.
pub const MAX_ZONE_ENTRIES: usize = 4_096;
/// Hard cap on distinct pinned zone STHs cached by a `SovereignResolver`.
pub const MAX_PINNED_ZONES: usize = 4_096;
/// Hard cap on wire transcript frames retained for inspection.
pub const MAX_WIRE_TRANSCRIPT_FRAMES: usize = 128;

/// Local user-controlled petname root anchor binding a memorable label to a
/// self-certifying `ZoneKey` and its strict-majority `WitnessPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PetnameAnchor {
    pub zone_key: ZoneKey,
    pub witness_policy: WitnessPolicy,
}

/// Bounded GNS-style local petname table replacing ICANN root zones & X.509 CAs.
#[derive(Clone, Debug, Default)]
pub struct PetnameTable {
    anchors: BTreeMap<String, PetnameAnchor>,
}

impl PetnameTable {
    pub fn new() -> Self {
        Self {
            anchors: BTreeMap::new(),
        }
    }

    pub fn insert(
        &mut self,
        petname: &str,
        zone_key: ZoneKey,
        witness_policy: WitnessPolicy,
    ) -> Result<(), NameError> {
        let canonical = normalize_label(petname)?;
        if canonical == APEX_LABEL {
            return Err(NameError::InvalidName("petname cannot be '@'"));
        }
        zone_key.validate()?;
        if !self.anchors.contains_key(&canonical) && self.anchors.len() >= MAX_PETNAMES {
            return Err(NameError::CapacityExceeded);
        }
        self.anchors.insert(
            canonical,
            PetnameAnchor {
                zone_key,
                witness_policy,
            },
        );
        Ok(())
    }

    pub fn get(&self, petname: &str) -> Option<&PetnameAnchor> {
        let canonical = normalize_label(petname).ok()?;
        self.anchors.get(&canonical)
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

// =========================================================================
// Zone Authority (Self-Certifying Zone Publisher)
// =========================================================================

/// Self-certifying naming zone owner maintaining its records, subzone delegations,
/// 256-bit `SparseMerkleTree`, append-only `SthLog`, and blinded DHT publication.
pub struct ZoneAuthority {
    identity: RnetIdentity,
    epoch: Epoch,
    epoch_salt: [u8; 32],
    tree_version: u64,
    smt: SparseMerkleTree,
    sth_log: SthLog,
    sth_log_leaves: Vec<[u8; 32]>,
    entries: BTreeMap<String, ZoneEntry>,
    label_versions: BTreeMap<String, u64>,
    last_sth: Option<SignedTreeHead>,
}

impl fmt::Debug for ZoneAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZoneAuthority")
            .field("zone_key", &self.zone_key())
            .field("epoch", &self.epoch)
            .field("tree_version", &self.tree_version)
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl ZoneAuthority {
    /// Generate a brand-new zone authority with fresh CSPRNG keys and epoch salt.
    pub fn generate() -> Self {
        Self::from_identity(RnetIdentity::generate())
    }

    /// Create a zone authority from an existing `RnetIdentity` and fresh CSPRNG `epoch_salt`.
    pub fn from_identity(identity: RnetIdentity) -> Self {
        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        Self::from_identity_with_salt(identity, salt)
    }

    /// Create a zone authority with an explicit initial `epoch_salt`.
    pub fn from_identity_with_salt(identity: RnetIdentity, epoch_salt: [u8; 32]) -> Self {
        Self {
            identity,
            epoch: Epoch(1),
            epoch_salt,
            tree_version: 0,
            smt: SparseMerkleTree::new(),
            sth_log: SthLog::new(),
            sth_log_leaves: Vec::new(),
            entries: BTreeMap::new(),
            label_versions: BTreeMap::new(),
            last_sth: None,
        }
    }

    pub fn zone_key(&self) -> ZoneKey {
        ZoneKey::from_identity(&self.identity)
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub fn epoch_salt(&self) -> [u8; 32] {
        self.epoch_salt
    }

    pub fn tree_version(&self) -> u64 {
        self.tree_version
    }

    pub fn smt(&self) -> &SparseMerkleTree {
        &self.smt
    }

    pub fn sth_log(&self) -> &SthLog {
        &self.sth_log
    }

    pub fn last_sth(&self) -> Option<&SignedTreeHead> {
        self.last_sth.as_ref()
    }

    /// Advance the zone's naming epoch and draw a fresh 32-byte CSPRNG `epoch_salt`,
    /// rotating all blinded DHT storage keys across the keyspace.
    pub fn rotate_epoch(&mut self) -> Result<Epoch, NameError> {
        let next = self
            .epoch
            .next()
            .ok_or(NameError::CapacityExceeded)?;
        self.epoch = next;
        rand::rngs::OsRng.fill_bytes(&mut self.epoch_salt);
        Ok(self.epoch)
    }

    /// Create, sign, and stage a monotonic endpoint `SignedNameRecord` for `label`.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_endpoint(
        &mut self,
        label: &str,
        target_ed25519_pub: [u8; 32],
        target_x25519_pub: [u8; 32],
        target_as: AsId,
        locator_hint: Option<String>,
        capabilities: Vec<String>,
        inception_unix: u64,
        expiration_unix: u64,
    ) -> Result<SignedNameRecord, NameError> {
        let canonical = normalize_label(label)?;
        if !self.entries.contains_key(&canonical) && self.entries.len() >= MAX_ZONE_ENTRIES {
            return Err(NameError::CapacityExceeded);
        }
        let next_ver = self
            .label_versions
            .get(&canonical)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(NameError::CapacityExceeded)?;

        let zone_key = self.zone_key();
        let record = NameRecord {
            label_hash: hash_label(&zone_key, &canonical),
            target_node: NodeId::from_ed25519_pub(&target_ed25519_pub),
            target_as,
            ed25519_pub: target_ed25519_pub,
            x25519_pub: target_x25519_pub,
            locator_hint,
            capabilities,
            monotonic_version: next_ver,
            inception_unix,
            expiration_unix,
            epoch: self.epoch,
        };
        let signed = SignedNameRecord::sign(&self.identity, record)?;
        self.label_versions.insert(canonical.clone(), next_ver);
        self.entries.insert(canonical, ZoneEntry::Endpoint(signed.clone()));
        Ok(signed)
    }

    /// Create, sign, and stage a monotonic cryptographic subzone `SignedDelegationRecord`.
    pub fn upsert_delegation(
        &mut self,
        label: &str,
        child_zone: ZoneKey,
        child_witness_policy: Option<&WitnessPolicy>,
        inception_unix: u64,
        expiration_unix: u64,
    ) -> Result<SignedDelegationRecord, NameError> {
        let canonical = normalize_label(label)?;
        if canonical == APEX_LABEL {
            return Err(NameError::InvalidDelegation);
        }
        if !self.entries.contains_key(&canonical) && self.entries.len() >= MAX_ZONE_ENTRIES {
            return Err(NameError::CapacityExceeded);
        }
        let next_ver = self
            .label_versions
            .get(&canonical)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(NameError::CapacityExceeded)?;

        let zone_key = self.zone_key();
        let (child_witnesses, child_witness_threshold) = match child_witness_policy {
            Some(p) => (p.witnesses.clone(), p.threshold as u8),
            None => (Vec::new(), 0),
        };
        let delegation = DelegationRecord {
            label_hash: hash_label(&zone_key, &canonical),
            child_zone,
            child_witnesses,
            child_witness_threshold,
            monotonic_version: next_ver,
            inception_unix,
            expiration_unix,
            epoch: self.epoch,
        };
        let signed = SignedDelegationRecord::sign(&self.identity, delegation)?;
        self.label_versions.insert(canonical.clone(), next_ver);
        self.entries
            .insert(canonical, ZoneEntry::Delegation(signed.clone()));
        Ok(signed)
    }

    /// Commit all staged zone entries into the 256-bit `SparseMerkleTree`, append to
    /// the zone's `SthLog`, sign a new `SignedTreeHead`, and obtain witness quorum cosignatures.
    pub fn commit_and_cosign(
        &mut self,
        witnesses: &mut [WitnessNode],
        policy: &WitnessPolicy,
        now_unix: u64,
    ) -> Result<SignedTreeHead, NameError> {
        let prev_smt_root = self
            .last_sth
            .as_ref()
            .map(|s| s.smt_root)
            .unwrap_or([0u8; 32]);
        let prev_version = self.tree_version;
        if self.sth_log_leaves.len() >= MAX_STH_LOG_LEAVES {
            return Err(NameError::CapacityExceeded);
        }
        let new_version = prev_version
            .checked_add(1)
            .ok_or(NameError::CapacityExceeded)?;

        let mut next_smt = SparseMerkleTree::new();
        for entry in self.entries.values() {
            let key = entry.label_hash();
            let vh = entry.value_hash()?;
            next_smt.update(key, vh);
        }
        let smt_root = next_smt.root();
        let zone_key = self.zone_key();

        let mut next_log = self.sth_log.clone();
        let leaf = crate::smt::sth_log_leaf_hash(
            &zone_key,
            new_version,
            self.epoch,
            &self.epoch_salt,
            &smt_root,
        );
        let log_root = next_log.append(leaf);
        let log_tip_proof = next_log.prove_tip_inclusion()?;

        let mut sth = SignedTreeHead::sign_zone(
            &self.identity,
            new_version,
            self.epoch,
            self.epoch_salt,
            smt_root,
            prev_smt_root,
            log_root,
            log_tip_proof,
            now_unix,
        )?;

        let consistency_opt = if prev_version > 0 {
            Some(next_log.prove_consistency(prev_version, new_version)?)
        } else {
            None
        };

        for w in witnesses.iter_mut() {
            if let Ok(sig) = w.cosign_sth(&sth, consistency_opt.as_ref()) {
                sth.witness_sigs.push(sig);
            }
        }
        sth.verify_with_quorum(&zone_key, policy)?;

        // Commit state only after quorum cosigning succeeds!
        self.smt = next_smt;
        self.sth_log = next_log;
        self.sth_log_leaves.push(leaf);
        self.tree_version = new_version;
        self.last_sth = Some(sth.clone());
        Ok(sth)
    }

    /// Build AEAD-encrypted blinded `EncryptedRecordBox`es for all entries committed
    /// in the current SMT/STH snapshot (`SEC-NAME-01`).
    pub fn build_encrypted_boxes(&self) -> Result<Vec<EncryptedRecordBox>, NameError> {
        let sth = self.last_sth.as_ref().ok_or(NameError::InvalidSmtProof)?;
        let zone_key = self.zone_key();
        let mut boxes = Vec::with_capacity(self.entries.len());

        for (label, entry) in &self.entries {
            let key = entry.label_hash();
            let smt_proof = self.smt.prove_inclusion(&key)?;
            let bundle = SignedRecordBundle {
                entry: entry.clone(),
                smt_proof,
                sth_tree_version: sth.tree_version,
            };
            let pt = bundle.encode()?;
            let enc = EncryptedRecordBox::seal(
                &zone_key,
                &sth.epoch_salt,
                label,
                sth.tree_version,
                &pt,
            )?;
            boxes.push(enc);
        }
        Ok(boxes)
    }

    /// Commit staged zone records, collect witness quorum signatures, publish the STH,
    /// and store all blinded `EncryptedRecordBox`es into `cluster` via `publisher_id`.
    ///
    /// Returns `(SignedTreeHead, all_store_wire_frames)` so callers/tests can inspect wire privacy.
    pub fn publish_to_cluster(
        &mut self,
        cluster: &mut DhtCluster,
        publisher_id: NodeId,
        witnesses: &mut [WitnessNode],
        policy: &WitnessPolicy,
        now_unix: u64,
    ) -> Result<(SignedTreeHead, Vec<Vec<u8>>), NameError> {
        let sth = self.commit_and_cosign(witnesses, policy, now_unix)?;
        cluster.put_sth(sth.clone(), self.sth_log_leaves.clone())?;
        let boxes = self.build_encrypted_boxes()?;
        let mut all_wire = Vec::new();
        for b in boxes {
            let (_, frames) = cluster.put_blinded(publisher_id, b, now_unix)?;
            all_wire.extend(frames);
        }
        Ok((sth, all_wire))
    }
}

// =========================================================================
// Sovereign Zero-CA Resolver (`NameResolver` Implementation)
// =========================================================================

/// Full Layer 5.5 sovereign naming resolver implementing `rnet_core::traits::NameResolver`.
///
/// Enforces ALL `SEC-NAME-01..04` security invariants fail-closed:
/// - Blinded DHT query & AEAD box decryption (`SEC-NAME-01`)
/// - Strict Ed25519 signature verification, `inception <= now <= expiration`,
///   and monotonic version floor anti-rollback (`SEC-NAME-02`)
/// - 256-bit Sparse Merkle Tree inclusion proof + strict-majority witness quorum STH
///   + RFC 6962 consistency verification & split-view equivocation detection (`SEC-NAME-03`)
/// - S/Kademlia node-disjoint lookup paths across authenticated AS-diverse peers (`SEC-NAME-04`)
#[derive(Debug)]
pub struct SovereignResolver {
    cluster: DhtCluster,
    requester_id: NodeId,
    petnames: PetnameTable,
    default_witness_policy: Option<WitnessPolicy>,
    pinned_sths: BTreeMap<ZoneKey, SignedTreeHead>,
    version_floors: BTreeMap<(ZoneKey, [u8; 32]), (u64, [u8; 32])>,
    last_wire_transcript: Vec<Vec<u8>>,
}

impl SovereignResolver {
    /// Construct a new sovereign resolver attached to an authenticated `DhtCluster`.
    pub fn new(cluster: DhtCluster, requester_id: NodeId) -> Result<Self, NameError> {
        if cluster.get_node(&requester_id).is_none() {
            return Err(NameError::NotFound);
        }
        Ok(Self {
            cluster,
            requester_id,
            petnames: PetnameTable::new(),
            default_witness_policy: None,
            pinned_sths: BTreeMap::new(),
            version_floors: BTreeMap::new(),
            last_wire_transcript: Vec::new(),
        })
    }

    /// Add a local petname root anchor binding `petname -> (zone_key, witness_policy)`.
    pub fn add_petname(
        &mut self,
        petname: &str,
        zone_key: ZoneKey,
        witness_policy: WitnessPolicy,
    ) -> Result<(), NameError> {
        self.petnames.insert(petname, zone_key, witness_policy)
    }

    /// Configure an optional default witness quorum policy used for direct self-certifying
    /// `zk-<hex>` root anchors (fail-closed if unset when resolving `zk-<hex>`).
    pub fn set_default_witness_policy(&mut self, policy: WitnessPolicy) {
        self.default_witness_policy = Some(policy);
    }

    pub fn cluster(&self) -> &DhtCluster {
        &self.cluster
    }

    pub fn cluster_mut(&mut self) -> &mut DhtCluster {
        &mut self.cluster
    }

    pub fn pinned_sth(&self, zone_key: &ZoneKey) -> Option<&SignedTreeHead> {
        self.pinned_sths.get(zone_key)
    }

    /// Wire RPC bytes captured from the most recent resolution (for zero-plaintext privacy proofs).
    pub fn last_wire_transcript(&self) -> &[Vec<u8>] {
        &self.last_wire_transcript
    }

    /// Verify and pin a `SignedTreeHead` for `zone_key` against `policy` and any previously
    /// observed STH, catching rollback, under-quorum STHs, and split-view equivocation.
    pub fn verify_and_pin_sth(
        &mut self,
        zone_key: &ZoneKey,
        policy: &WitnessPolicy,
        candidate: &SignedTreeHead,
        consistency: Option<&ConsistencyProof>,
    ) -> Result<(), NameError> {
        candidate.verify_with_quorum(zone_key, policy)?;
        if let Some(pinned) = self.pinned_sths.get(zone_key) {
            verify_sth_consistency(pinned, candidate, consistency)?;
        } else if candidate.tree_version == 1 {
            let expected_leaf = candidate.log_leaf_hash();
            if !rnet_asm::ct_eq_32(&candidate.log_root, &expected_leaf) {
                return Err(NameError::InvalidSmtProof);
            }
        }
        if !self.pinned_sths.contains_key(zone_key) && self.pinned_sths.len() >= MAX_PINNED_ZONES {
            return Err(NameError::CapacityExceeded);
        }
        self.pinned_sths.insert(*zone_key, candidate.clone());
        Ok(())
    }

    /// Observe a gossiped `SignedTreeHead` from another resolver/peer (e.g. Alice <-> Bob gossip).
    ///
    /// If the gossiped STH conflicts with our pinned STH (same version different root, or
    /// forked higher version failing consistency), returns `Err(NameError::EquivocationDetected)`
    /// alongside cryptographic `EquivocationEvidence` via `detect_gossip_equivocation`.
    pub fn detect_gossip_equivocation(
        &self,
        zone_key: &ZoneKey,
        policy: &WitnessPolicy,
        gossip_sth: &SignedTreeHead,
        consistency: Option<&ConsistencyProof>,
    ) -> Result<Option<EquivocationEvidence>, NameError> {
        gossip_sth.verify_with_quorum(zone_key, policy)?;
        let Some(pinned) = self.pinned_sths.get(zone_key) else {
            return Ok(None);
        };
        let (older, newer) = if pinned.tree_version <= gossip_sth.tree_version {
            (pinned, gossip_sth)
        } else {
            (gossip_sth, pinned)
        };
        match verify_sth_consistency(older, newer, consistency) {
            Ok(()) => Ok(None),
            Err(NameError::EquivocationDetected) => Ok(Some(EquivocationEvidence {
                zone_key: *zone_key,
                sth_a: pinned.clone(),
                sth_b: gossip_sth.clone(),
            })),
            Err(e) => Err(e),
        }
    }

    /// Verify a standalone `SignedRecordBundle` against a witness-verified `SignedTreeHead`
    /// and this resolver's monotonic version floor (`SEC-NAME-02`, `SEC-NAME-03`).
    pub fn verify_bundle_against_sth(
        &mut self,
        zone_key: &ZoneKey,
        canonical_label: &str,
        sth: &SignedTreeHead,
        bundle: &SignedRecordBundle,
        now_unix: u64,
    ) -> Result<ZoneEntry, NameError> {
        if bundle.sth_tree_version != sth.tree_version {
            return Err(NameError::InvalidSmtProof);
        }
        let label_hash = hash_label(zone_key, canonical_label);
        match &bundle.entry {
            ZoneEntry::Endpoint(signed) => {
                signed.verify(zone_key, canonical_label, now_unix)?;
            }
            ZoneEntry::Delegation(signed_del) => {
                signed_del.verify(zone_key, canonical_label, now_unix)?;
            }
        }
        let val_hash = bundle.entry.value_hash()?;
        bundle
            .smt_proof
            .verify(&sth.smt_root, &label_hash, &val_hash)?;

        // Check monotonic version floor and same-version equivocation!
        let floor_key = (*zone_key, label_hash);
        let new_ver = bundle.entry.monotonic_version();
        if let Some(&(floor_ver, prev_val_hash)) = self.version_floors.get(&floor_key) {
            if new_ver < floor_ver {
                return Err(NameError::RollbackDetected);
            }
            if new_ver == floor_ver && !rnet_asm::ct_eq_32(&prev_val_hash, &val_hash) {
                return Err(NameError::EquivocationDetected);
            }
        }
        if !self.version_floors.contains_key(&floor_key)
            && self.version_floors.len() >= MAX_VERSION_FLOORS
        {
            return Err(NameError::CapacityExceeded);
        }
        self.version_floors.insert(floor_key, (new_ver, val_hash));
        Ok(bundle.entry.clone())
    }

    fn fetch_verified_sth(
        &mut self,
        zone_key: &ZoneKey,
        policy: &WitnessPolicy,
    ) -> Result<SignedTreeHead, NameError> {
        let pinned_ver = self.pinned_sths.get(zone_key).map(|s| s.tree_version);
        let candidates = self.cluster.get_sth_candidates(zone_key, pinned_ver);

        if candidates.is_empty() {
            return self
                .pinned_sths
                .get(zone_key)
                .cloned()
                .ok_or(NameError::InsufficientWitnessQuorum);
        }

        // Step 1: Detect ANY zone-signed same-version split-view conflict (even if under-quorum!).
        let mut zone_signed: Vec<SignedTreeHead> = Vec::new();
        let mut verified_candidates: Vec<(SignedTreeHead, Option<ConsistencyProof>)> = Vec::new();
        let mut last_err = NameError::InsufficientWitnessQuorum;

        for (cand, cp) in candidates {
            if cand.verify_zone_signature(zone_key).is_ok() {
                for prev_z in &zone_signed {
                    if prev_z.tree_version == cand.tree_version {
                        verify_sth_consistency(prev_z, &cand, None)?;
                    }
                }
                zone_signed.push(cand.clone());
            }
            match cand.verify_with_quorum(zone_key, policy) {
                Ok(()) => verified_candidates.push((cand, cp)),
                Err(e) => last_err = e,
            }
        }
        if verified_candidates.is_empty() {
            return Err(last_err);
        }

        // Step 2: Select highest tree_version candidate, preferring candidates carrying a ConsistencyProof!
        verified_candidates.sort_by_key(|(s, cp)| (s.tree_version, cp.is_some()));
        let (best_sth, best_cp) = verified_candidates
            .pop()
            .ok_or(NameError::InsufficientWitnessQuorum)?;

        // Step 3: Cross-version split-view check against any lower-version quorum-verified STH
        // returned by other peers in the cluster (even when resolver was previously unpinned!).
        let mut checked_versions = std::collections::BTreeSet::new();
        for (other_sth, _) in &verified_candidates {
            if other_sth.tree_version == best_sth.tree_version {
                verify_sth_consistency(other_sth, &best_sth, None)?;
            } else if checked_versions.insert(other_sth.tree_version) {
                let proofs = self
                    .cluster
                    .get_sth_candidates(zone_key, Some(other_sth.tree_version));
                let matching_cp = proofs.into_iter().find_map(|(s, cp)| {
                    if s.tree_version == best_sth.tree_version
                        && rnet_asm::ct_eq_32(&s.log_root, &best_sth.log_root)
                    {
                        cp
                    } else {
                        None
                    }
                });
                verify_sth_consistency(other_sth, &best_sth, matching_cp.as_ref())?;
            }
        }

        self.verify_and_pin_sth(zone_key, policy, &best_sth, best_cp.as_ref())?;
        Ok(best_sth)
    }

    fn is_high_signal_error(e: &NameError) -> bool {
        matches!(
            e,
            NameError::RecordExpired
                | NameError::RecordPremature
                | NameError::RollbackDetected
                | NameError::EquivocationDetected
                | NameError::InvalidSmtProof
        )
    }

    fn resolve_single_label(
        &mut self,
        zone_key: &ZoneKey,
        policy: &WitnessPolicy,
        canonical_label: &str,
        now_unix: u64,
    ) -> Result<(ZoneEntry, SignedTreeHead), NameError> {
        let sth = self.fetch_verified_sth(zone_key, policy)?;
        let storage_key = derive_storage_key(zone_key, &sth.epoch_salt, canonical_label);

        let lookup = self
            .cluster
            .get_blinded_disjoint(self.requester_id, storage_key, now_unix)?;
        for frame in lookup.wire_transcript {
            if self.last_wire_transcript.len() < MAX_WIRE_TRANSCRIPT_FRAMES {
                self.last_wire_transcript.push(frame);
            }
        }

        if lookup.boxes.is_empty() {
            return Err(NameError::NotFound);
        }

        let mut last_err = NameError::AuthenticationFailed;
        for enc_box in &lookup.boxes {
            let pt = match enc_box.open(zone_key, &sth.epoch_salt, canonical_label) {
                Ok(p) => p,
                Err(e) => {
                    if !Self::is_high_signal_error(&last_err) {
                        last_err = e;
                    }
                    continue;
                }
            };
            let bundle = match SignedRecordBundle::decode(&pt) {
                Ok(b) => b,
                Err(e) => {
                    if !Self::is_high_signal_error(&last_err) {
                        last_err = e;
                    }
                    continue;
                }
            };
            if bundle.sth_tree_version != enc_box.version {
                if !Self::is_high_signal_error(&last_err) {
                    last_err = NameError::AuthenticationFailed;
                }
                continue;
            }
            match self.verify_bundle_against_sth(zone_key, canonical_label, &sth, &bundle, now_unix)
            {
                Ok(entry) => return Ok((entry, sth)),
                Err(e) => {
                    if Self::is_high_signal_error(&e) || !Self::is_high_signal_error(&last_err) {
                        last_err = e;
                    }
                }
            }
        }
        Err(last_err)
    }

    fn resolve_anchor(&self, rightmost: &str) -> Result<(ZoneKey, WitnessPolicy), NameError> {
        if let Some(anchor) = self.petnames.get(rightmost) {
            return Ok((anchor.zone_key, anchor.witness_policy.clone()));
        }
        if rightmost.starts_with("zk-") {
            let zk = ZoneKey::from_hex(rightmost).ok_or(NameError::ZoneNotFound)?;
            let policy = self
                .default_witness_policy
                .clone()
                .ok_or(NameError::InsufficientWitnessQuorum)?;
            return Ok((zk, policy));
        }
        Err(NameError::ZoneNotFound)
    }
}

impl NameResolver for SovereignResolver {
    type Error = NameError;

    /// Resolve a hierarchical RedeemedNet name (e.g. `"edge.corp"` or `"api.eu.corp"`
    /// or `"service.zk-<64-hex>"`) into a cryptographically verified `ResolvedRecord`.
    fn resolve(&mut self, name: &str, now_unix: u64) -> Result<ResolvedRecord, Self::Error> {
        self.last_wire_transcript.clear();
        let labels = normalize_name(name)?;
        let canonical_full = labels.join(".");

        let (anchor_label, remaining) = labels
            .split_last()
            .ok_or(NameError::InvalidName("empty name"))?;
        let (mut current_zone, mut current_policy) = self.resolve_anchor(anchor_label)?;

        if remaining.is_empty() {
            // Direct apex resolution (`@`) inside the petname zone.
            let (entry, _sth) =
                self.resolve_single_label(&current_zone, &current_policy, APEX_LABEL, now_unix)?;
            return match entry {
                ZoneEntry::Endpoint(signed) => Ok(ResolvedRecord {
                    name: canonical_full,
                    target_node: signed.record.target_node,
                    target_as: signed.record.target_as,
                    ed25519_pub: signed.record.ed25519_pub,
                    x25519_pub: signed.record.x25519_pub,
                    locator_hint: signed.record.locator_hint,
                    valid_until_unix: signed.record.expiration_unix,
                    epoch: signed.record.epoch,
                }),
                ZoneEntry::Delegation(_) => Err(NameError::InvalidDelegation),
            };
        }

        // Walk right-to-left: intermediate labels MUST be valid cryptographic delegations;
        // leftmost label MUST be a verified endpoint `NameRecord`.
        let mut depth = 0usize;
        for (idx, lbl) in remaining.iter().rev().enumerate() {
            let is_leaf = idx + 1 == remaining.len();
            if !is_leaf {
                depth += 1;
                if depth > MAX_DELEGATION_DEPTH {
                    return Err(NameError::DelegationDepthExceeded);
                }
                let (entry, _) =
                    self.resolve_single_label(&current_zone, &current_policy, lbl, now_unix)?;
                match entry {
                    ZoneEntry::Delegation(del) => {
                        current_zone = del.delegation.child_zone;
                        if !del.delegation.child_witnesses.is_empty() {
                            current_policy = WitnessPolicy::new(
                                del.delegation.child_witnesses,
                                del.delegation.child_witness_threshold as usize,
                            )?;
                        }
                    }
                    ZoneEntry::Endpoint(_) => return Err(NameError::InvalidDelegation),
                }
            } else {
                let (entry, _) =
                    self.resolve_single_label(&current_zone, &current_policy, lbl, now_unix)?;
                return match entry {
                    ZoneEntry::Endpoint(signed) => Ok(ResolvedRecord {
                        name: canonical_full,
                        target_node: signed.record.target_node,
                        target_as: signed.record.target_as,
                        ed25519_pub: signed.record.ed25519_pub,
                        x25519_pub: signed.record.x25519_pub,
                        locator_hint: signed.record.locator_hint,
                        valid_until_unix: signed.record.expiration_unix,
                        epoch: signed.record.epoch,
                    }),
                    ZoneEntry::Delegation(del) => {
                        // RFC 9498 / DNS subzone apex resolution: when a leaf label is a
                        // delegated subzone, resolve its `@` apex record inside `child_zone`!
                        depth += 1;
                        if depth > MAX_DELEGATION_DEPTH {
                            return Err(NameError::DelegationDepthExceeded);
                        }
                        let child_zone = del.delegation.child_zone;
                        let child_policy = if !del.delegation.child_witnesses.is_empty() {
                            WitnessPolicy::new(
                                del.delegation.child_witnesses,
                                del.delegation.child_witness_threshold as usize,
                            )?
                        } else {
                            current_policy.clone()
                        };
                        let (apex_entry, _) = self.resolve_single_label(
                            &child_zone,
                            &child_policy,
                            APEX_LABEL,
                            now_unix,
                        )?;
                        match apex_entry {
                            ZoneEntry::Endpoint(signed) => Ok(ResolvedRecord {
                                name: canonical_full,
                                target_node: signed.record.target_node,
                                target_as: signed.record.target_as,
                                ed25519_pub: signed.record.ed25519_pub,
                                x25519_pub: signed.record.x25519_pub,
                                locator_hint: signed.record.locator_hint,
                                valid_until_unix: signed.record.expiration_unix,
                                epoch: signed.record.epoch,
                            }),
                            ZoneEntry::Delegation(_) => Err(NameError::NotFound),
                        }
                    }
                };
            }
        }

        Err(NameError::NotFound)
    }
}
