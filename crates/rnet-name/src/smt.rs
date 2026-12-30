//! 256-bit Sparse Merkle Tree (`SparseMerkleTree`), append-only STH Merkle log
//! consistency proofs (RFC 6962 style), and witness-quorum co-signed
//! `SignedTreeHead` anti-equivocation (`SEC-NAME-03`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use rnet_core::magic::{MAGIC_NAME, PROTOCOL_VERSION};
use rnet_core::{verify_sig, Epoch, RnetIdentity, WireReader, WireWriter};

use crate::error::NameError;
use crate::record::{ZoneEntry, ZoneKey};

/// Maximum number of trusted witnesses permitted in a `WitnessPolicy`.
pub const MAX_WITNESSES: usize = 64;
/// Maximum number of sibling hashes in a 256-bit SMT proof.
pub const MAX_SMT_DEPTH: usize = 256;
/// Maximum number of hashes in an RFC 6962 STH log consistency proof (`ceil(log2(u64::MAX))`).
pub const MAX_CONSISTENCY_PROOF_LEN: usize = 64;
/// Maximum STH append-only log leaves retained in bounded zone / DHT history.
pub const MAX_STH_LOG_LEAVES: usize = 4_096;

const WIRE_TAG_SMT_PROOF: u8 = 0x20;
const WIRE_TAG_STH_BODY: u8 = 0x21;
const WIRE_TAG_SIGNED_STH: u8 = 0x22;
const WIRE_TAG_CONSISTENCY_PROOF: u8 = 0x23;
const WIRE_TAG_RECORD_BUNDLE: u8 = 0x24;

// =========================================================================
// 1. Domain-Separated BLAKE3 SMT Hashing Primitives
// =========================================================================

/// Compute the canonical empty-leaf sentinel hash (`rnet-v1:name:smt-empty`).
pub fn smt_empty_leaf_hash() -> [u8; 32] {
    *blake3::hash(b"rnet-v1:name:smt-empty\0").as_bytes()
}

/// Compute a domain-separated populated SMT leaf hash binding BOTH `key` (`label_hash`)
/// and `value_hash` (`ZoneEntry::value_hash`).
pub fn smt_leaf_hash(key: &[u8; 32], value_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"rnet-v1:name:smt-leaf\0");
    h.update(&[0x00]);
    h.update(key);
    h.update(value_hash);
    *h.finalize().as_bytes()
}

/// Compute a domain-separated SMT internal node hash binding tree height `height_from_leaf`
/// (`1..=256`) and both children `(left, right)`.
pub fn smt_node_hash(height_from_leaf: u16, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"rnet-v1:name:smt-node\0");
    h.update(&[0x01]);
    h.update(&height_from_leaf.to_be_bytes());
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Precompute the 257 empty-subtree hashes (`defaults[0]` = empty leaf,
/// `defaults[256]` = completely empty 256-bit SMT root).
fn compute_default_hashes() -> [[u8; 32]; 257] {
    let mut d = [[0u8; 32]; 257];
    d[0] = smt_empty_leaf_hash();
    for h in 1..=256 {
        d[h] = smt_node_hash(h as u16, &d[h - 1], &d[h - 1]);
    }
    d
}

/// Lift a single isolated leaf sitting at `depth` (`0..=256`, where `256` is leaf level)
/// up through empty siblings to obtain its subtree hash at `depth`.
fn lift_single_leaf(
    key: &[u8; 32],
    leaf_hash: [u8; 32],
    depth: usize,
    defaults: &[[u8; 32]; 257],
) -> [u8; 32] {
    let mut cur = leaf_hash;
    // Climb from height 0 (depth 256) up to height (256 - depth)
    let target_height = 256 - depth;
    for h in 0..target_height {
        let bit_idx = (255 - h) as u32;
        let is_right = rnet_asm::prefix_bit_32(key, bit_idx).unwrap_or(false);
        let sib = &defaults[h];
        cur = if is_right {
            smt_node_hash((h + 1) as u16, sib, &cur)
        } else {
            smt_node_hash((h + 1) as u16, &cur, sib)
        };
    }
    cur
}

// =========================================================================
// 2. Compressed 256-bit Sparse Merkle Tree & Inclusion Proofs
// =========================================================================

#[derive(Clone, Debug)]
enum SmtNode {
    Leaf {
        key: [u8; 32],
        value_hash: [u8; 32],
        leaf_hash: [u8; 32],
        subtree_hash: [u8; 32],
    },
    Branch {
        left: Option<Box<SmtNode>>,
        right: Option<Box<SmtNode>>,
        hash: [u8; 32],
    },
}

impl SmtNode {
    fn hash(&self) -> [u8; 32] {
        match self {
            SmtNode::Leaf { subtree_hash, .. } => *subtree_hash,
            SmtNode::Branch { hash, .. } => *hash,
        }
    }

    fn insert(
        node: Option<Box<SmtNode>>,
        key: [u8; 32],
        value_hash: [u8; 32],
        leaf_hash: [u8; 32],
        depth: usize,
        defaults: &[[u8; 32]; 257],
    ) -> Box<SmtNode> {
        match node {
            None => {
                let subtree_hash = lift_single_leaf(&key, leaf_hash, depth, defaults);
                Box::new(SmtNode::Leaf {
                    key,
                    value_hash,
                    leaf_hash,
                    subtree_hash,
                })
            }
            Some(boxed) => match *boxed {
                SmtNode::Leaf {
                    key: old_key,
                    value_hash: old_val,
                    leaf_hash: old_lh,
                    ..
                } => {
                    if rnet_asm::ct_eq_32(&old_key, &key) {
                        let subtree_hash = lift_single_leaf(&key, leaf_hash, depth, defaults);
                        return Box::new(SmtNode::Leaf {
                            key,
                            value_hash,
                            leaf_hash,
                            subtree_hash,
                        });
                    }
                    // Split into branch at current depth and push both leaves down
                    let old_right = rnet_asm::prefix_bit_32(&old_key, depth as u32).unwrap_or(false);
                    let new_right = rnet_asm::prefix_bit_32(&key, depth as u32).unwrap_or(false);

                    let (left, right) = if old_right == new_right {
                        let child_old = Box::new(SmtNode::Leaf {
                            key: old_key,
                            value_hash: old_val,
                            leaf_hash: old_lh,
                            subtree_hash: lift_single_leaf(&old_key, old_lh, depth + 1, defaults),
                        });
                        let merged = Self::insert(
                            Some(child_old),
                            key,
                            value_hash,
                            leaf_hash,
                            depth + 1,
                            defaults,
                        );
                        if new_right {
                            (None, Some(merged))
                        } else {
                            (Some(merged), None)
                        }
                    } else {
                        let leaf_old = Box::new(SmtNode::Leaf {
                            key: old_key,
                            value_hash: old_val,
                            leaf_hash: old_lh,
                            subtree_hash: lift_single_leaf(&old_key, old_lh, depth + 1, defaults),
                        });
                        let leaf_new = Box::new(SmtNode::Leaf {
                            key,
                            value_hash,
                            leaf_hash,
                            subtree_hash: lift_single_leaf(&key, leaf_hash, depth + 1, defaults),
                        });
                        if new_right {
                            (Some(leaf_old), Some(leaf_new))
                        } else {
                            (Some(leaf_new), Some(leaf_old))
                        }
                    };
                    let height = (256 - depth) as u16;
                    let lh = left
                        .as_ref()
                        .map(|n| n.hash())
                        .unwrap_or(defaults[255 - depth]);
                    let rh = right
                        .as_ref()
                        .map(|n| n.hash())
                        .unwrap_or(defaults[255 - depth]);
                    let hash = smt_node_hash(height, &lh, &rh);
                    Box::new(SmtNode::Branch { left, right, hash })
                }
                SmtNode::Branch {
                    mut left,
                    mut right,
                    ..
                } => {
                    let is_right = rnet_asm::prefix_bit_32(&key, depth as u32).unwrap_or(false);
                    if is_right {
                        right = Some(Self::insert(
                            right,
                            key,
                            value_hash,
                            leaf_hash,
                            depth + 1,
                            defaults,
                        ));
                    } else {
                        left = Some(Self::insert(
                            left,
                            key,
                            value_hash,
                            leaf_hash,
                            depth + 1,
                            defaults,
                        ));
                    }
                    let height = (256 - depth) as u16;
                    let lh = left
                        .as_ref()
                        .map(|n| n.hash())
                        .unwrap_or(defaults[255 - depth]);
                    let rh = right
                        .as_ref()
                        .map(|n| n.hash())
                        .unwrap_or(defaults[255 - depth]);
                    let hash = smt_node_hash(height, &lh, &rh);
                    Box::new(SmtNode::Branch { left, right, hash })
                }
            },
        }
    }
}

/// Compressed 256-bit Sparse Merkle Tree inclusion proof.
///
/// `sibling_bitmap` marks (bit `h` in `0..256`, LSB-first within each byte) which
/// heights `h` from leaf to root have a non-default sibling stored in `siblings`
/// in ascending order of `h`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtProof {
    pub key: [u8; 32],
    pub value_hash: [u8; 32],
    pub sibling_bitmap: [u8; 32],
    pub siblings: Vec<[u8; 32]>,
}

impl SmtProof {
    /// Strictly verify that `(expected_key, expected_value_hash)` is committed inside
    /// `expected_root` with zero extra/missing siblings and constant-time root comparison.
    pub fn verify(
        &self,
        expected_root: &[u8; 32],
        expected_key: &[u8; 32],
        expected_value_hash: &[u8; 32],
    ) -> Result<(), NameError> {
        if !rnet_asm::ct_eq_32(&self.key, expected_key)
            || !rnet_asm::ct_eq_32(&self.value_hash, expected_value_hash)
        {
            return Err(NameError::InvalidSmtProof);
        }
        let expected_count: usize = self
            .sibling_bitmap
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum();
        if expected_count != self.siblings.len() || self.siblings.len() > MAX_SMT_DEPTH {
            return Err(NameError::InvalidSmtProof);
        }

        let defaults = compute_default_hashes();
        let mut cur = smt_leaf_hash(&self.key, &self.value_hash);
        let mut sib_idx = 0usize;

        for h in 0..256usize {
            let has_non_default = ((self.sibling_bitmap[h >> 3] >> (h & 7)) & 1) != 0;
            let sibling = if has_non_default {
                let s = self
                    .siblings
                    .get(sib_idx)
                    .ok_or(NameError::InvalidSmtProof)?;
                sib_idx += 1;
                s
            } else {
                &defaults[h]
            };
            let bit_idx = (255 - h) as u32;
            let is_right = rnet_asm::prefix_bit_32(&self.key, bit_idx)
                .ok_or(NameError::InvalidSmtProof)?;
            cur = if is_right {
                smt_node_hash((h + 1) as u16, sibling, &cur)
            } else {
                smt_node_hash((h + 1) as u16, &cur, sibling)
            };
        }

        if sib_idx != self.siblings.len() {
            return Err(NameError::InvalidSmtProof);
        }
        if !rnet_asm::ct_eq_32(&cur, expected_root) {
            return Err(NameError::InvalidSmtProof);
        }
        Ok(())
    }

    /// Encode proof with `MAGIC_NAME` framing.
    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        if self.siblings.len() > MAX_SMT_DEPTH {
            return Err(NameError::InvalidSmtProof);
        }
        let mut w = WireWriter::with_max_len(128 + 32 * MAX_SMT_DEPTH);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_SMT_PROOF)?;
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.value_hash)?;
        w.write_bytes(&self.sibling_bitmap)?;
        w.write_u16(self.siblings.len() as u16)?;
        for s in &self.siblings {
            w.write_bytes(s)?;
        }
        Ok(w.into_vec())
    }

    /// Decode proof strictly from `MAGIC_NAME` wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        if r.read_u8()? != WIRE_TAG_SMT_PROOF {
            return Err(NameError::MalformedPacket("unexpected SMT proof tag"));
        }
        let key = r.read_array::<32>()?;
        let value_hash = r.read_array::<32>()?;
        let sibling_bitmap = r.read_array::<32>()?;
        let count = r.read_u16()? as usize;
        if count > MAX_SMT_DEPTH || count.saturating_mul(32) > r.remaining() {
            return Err(NameError::InvalidSmtProof);
        }
        let mut siblings = Vec::with_capacity(count);
        for _ in 0..count {
            siblings.push(r.read_array::<32>()?);
        }
        r.finish()?;
        Ok(Self {
            key,
            value_hash,
            sibling_bitmap,
            siblings,
        })
    }
}

/// 256-bit Sparse Merkle Tree with domain-separated BLAKE3 leaf and internal hashes.
#[derive(Clone, Debug)]
pub struct SparseMerkleTree {
    root: Option<Box<SmtNode>>,
    leaves: BTreeMap<[u8; 32], [u8; 32]>,
    defaults: [[u8; 32]; 257],
}

impl Default for SparseMerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl SparseMerkleTree {
    /// Construct an empty 256-bit Sparse Merkle Tree.
    pub fn new() -> Self {
        Self {
            root: None,
            leaves: BTreeMap::new(),
            defaults: compute_default_hashes(),
        }
    }

    /// Number of populated keys in the tree.
    #[inline]
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Returns `true` if no keys have been inserted.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Current 256-bit Merkle root hash.
    pub fn root(&self) -> [u8; 32] {
        match &self.root {
            Some(node) => node.hash(),
            None => self.defaults[256],
        }
    }

    /// Insert or update `(key, value_hash)` and return the updated 256-bit root hash.
    pub fn update(&mut self, key: [u8; 32], value_hash: [u8; 32]) -> [u8; 32] {
        let lh = smt_leaf_hash(&key, &value_hash);
        let prev = self.root.take();
        self.root = Some(SmtNode::insert(
            prev,
            key,
            value_hash,
            lh,
            0,
            &self.defaults,
        ));
        self.leaves.insert(key, value_hash);
        self.root()
    }

    /// Look up the committed `value_hash` for `key`.
    pub fn get(&self, key: &[u8; 32]) -> Option<[u8; 32]> {
        self.leaves.get(key).copied()
    }

    /// Generate a compressed inclusion proof for `key`.
    pub fn prove_inclusion(&self, key: &[u8; 32]) -> Result<SmtProof, NameError> {
        let expected_val = self.leaves.get(key).copied().ok_or(NameError::NotFound)?;
        let mut bitmap = [0u8; 32];
        let mut top_down_siblings: Vec<(usize, [u8; 32])> = Vec::new();

        let mut cur = self.root.as_deref();
        let mut depth = 0usize;
        while let Some(node) = cur {
            match node {
                SmtNode::Leaf {
                    key: leaf_k,
                    value_hash: leaf_v,
                    ..
                } => {
                    if !rnet_asm::ct_eq_32(leaf_k, key) || !rnet_asm::ct_eq_32(leaf_v, &expected_val)
                    {
                        return Err(NameError::NotFound);
                    }
                    break;
                }
                SmtNode::Branch { left, right, .. } => {
                    let is_right = rnet_asm::prefix_bit_32(key, depth as u32)
                        .ok_or(NameError::InvalidSmtProof)?;
                    let h = 255 - depth;
                    let (next, sibling_opt) = if is_right {
                        (right.as_deref(), left.as_deref())
                    } else {
                        (left.as_deref(), right.as_deref())
                    };
                    if let Some(sib_node) = sibling_opt {
                        bitmap[h >> 3] |= 1u8 << (h & 7);
                        top_down_siblings.push((h, sib_node.hash()));
                    }
                    cur = next;
                    depth += 1;
                }
            }
        }

        // Proof verification consumes siblings bottom-up (`h = 0..256`).
        top_down_siblings.sort_by_key(|(h, _)| *h);
        let siblings = top_down_siblings.into_iter().map(|(_, hash)| hash).collect();

        Ok(SmtProof {
            key: *key,
            value_hash: expected_val,
            sibling_bitmap: bitmap,
            siblings,
        })
    }
}

// =========================================================================
// 3. Append-Only STH Merkle Log & RFC 6962 Consistency Proofs
// =========================================================================

/// Compute the domain-separated append-only log leaf hash for an STH state transition.
pub fn sth_log_leaf_hash(
    zone_key: &ZoneKey,
    tree_version: u64,
    epoch: Epoch,
    epoch_salt: &[u8; 32],
    smt_root: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"rnet-v1:name:log-leaf\0");
    h.update(&[0x00]);
    h.update(&zone_key.0);
    h.update(&tree_version.to_be_bytes());
    h.update(&epoch.to_be_bytes());
    h.update(epoch_salt);
    h.update(smt_root);
    *h.finalize().as_bytes()
}

fn sth_log_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"rnet-v1:name:log-node\0");
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

#[inline]
fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut p = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
    if p >= n {
        p >>= 1;
    }
    p
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    debug_assert!(!leaves.is_empty());
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = largest_power_of_two_less_than(leaves.len());
    let left = mth(&leaves[..k]);
    let right = mth(&leaves[k..]);
    sth_log_node_hash(&left, &right)
}

fn subproof(m: usize, leaves: &[[u8; 32]], complete: bool, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if m == n {
        if !complete {
            out.push(mth(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        subproof(m, &leaves[..k], complete, out);
        out.push(mth(&leaves[k..]));
    } else {
        subproof(m - k, &leaves[k..], false, out);
        out.push(mth(&leaves[..k]));
    }
}

/// Append-only transparency log over a zone's historical STH roots, enabling
/// logarithmic RFC 6962 consistency proofs (`old_version -> new_version`).
#[derive(Clone, Debug, Default)]
pub struct SthLog {
    leaves: Vec<[u8; 32]>,
}

impl SthLog {
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Append a new STH leaf commitment and return the new log root.
    pub fn append(&mut self, leaf_hash: [u8; 32]) -> [u8; 32] {
        self.leaves.push(leaf_hash);
        mth(&self.leaves)
    }

    /// Root hash at prefix size `size` (`1..=self.len()`).
    pub fn root_at(&self, size: usize) -> Option<[u8; 32]> {
        if size == 0 || size > self.leaves.len() {
            return None;
        }
        Some(mth(&self.leaves[..size]))
    }

    /// Compute the canonical RFC 6962 Merkle Tree Hash directly over an explicit leaf slice.
    pub fn root_of_leaves(leaves: &[[u8; 32]]) -> Option<[u8; 32]> {
        if leaves.is_empty() || leaves.len() > MAX_STH_LOG_LEAVES {
            return None;
        }
        Some(mth(leaves))
    }

    /// Generate an RFC 6962 rightmost-leaf inclusion proof binding the latest leaf
    /// (`leaves[len - 1]`) into the current Merkle log root (`popcount(len - 1) <= 64` left peaks,
    /// ordered bottom-up from leaf to root).
    pub fn prove_tip_inclusion(&self) -> Result<Vec<[u8; 32]>, NameError> {
        if self.leaves.is_empty() {
            return Err(NameError::InvalidSmtProof);
        }
        Self::prove_tip_inclusion_for_slice(&self.leaves)
    }

    /// Generate an RFC 6962 rightmost-leaf inclusion proof for a non-empty leaf slice.
    pub fn prove_tip_inclusion_for_slice(leaves: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, NameError> {
        if leaves.is_empty() || leaves.len() > MAX_STH_LOG_LEAVES {
            return Err(NameError::InvalidSmtProof);
        }
        let mut peaks_top_down = Vec::new();
        let mut slice = leaves;
        while slice.len() > 1 {
            let k = largest_power_of_two_less_than(slice.len());
            peaks_top_down.push(mth(&slice[..k]));
            slice = &slice[k..];
        }
        peaks_top_down.reverse();
        Ok(peaks_top_down)
    }

    /// Verify that `tip_leaf_hash` is committed as the rightmost (`tree_version`-th) leaf
    /// of `expected_log_root` using `tip_proof` (`[FINDING-NAME-1]`, `SEC-NAME-03`).
    pub fn verify_tip_inclusion(
        tree_version: u64,
        tip_leaf_hash: &[u8; 32],
        expected_log_root: &[u8; 32],
        tip_proof: &[[u8; 32]],
    ) -> Result<(), NameError> {
        if tree_version == 0 {
            return Err(NameError::InvalidSmtProof);
        }
        let expected_len = (tree_version - 1).count_ones() as usize;
        if tip_proof.len() != expected_len || tip_proof.len() > MAX_CONSISTENCY_PROOF_LEN {
            return Err(NameError::InvalidSmtProof);
        }
        let mut cur = *tip_leaf_hash;
        for left_peak in tip_proof {
            cur = sth_log_node_hash(left_peak, &cur);
        }
        if !rnet_asm::ct_eq_32(&cur, expected_log_root) {
            return Err(NameError::InvalidSmtProof);
        }
        Ok(())
    }

    /// Generate an RFC 6962 consistency proof from `old_size` to `new_size`.
    pub fn prove_consistency(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<ConsistencyProof, NameError> {
        let m = usize::try_from(old_size).map_err(|_| NameError::InvalidSmtProof)?;
        let n = usize::try_from(new_size).map_err(|_| NameError::InvalidSmtProof)?;
        if m == 0 || m > n || n > self.leaves.len() {
            return Err(NameError::InvalidSmtProof);
        }
        let mut path = Vec::new();
        if m < n {
            subproof(m, &self.leaves[..n], true, &mut path);
        }
        Ok(ConsistencyProof {
            old_version: old_size,
            new_version: new_size,
            path,
        })
    }
}

/// Logarithmic RFC 6962 consistency proof proving `old_log_root` at `old_version`
/// is an exact append-only prefix of `new_log_root` at `new_version`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsistencyProof {
    pub old_version: u64,
    pub new_version: u64,
    pub path: Vec<[u8; 32]>,
}

impl ConsistencyProof {
    /// Verify consistency between `(old_version, old_log_root)` and `(new_version, new_log_root)`
    /// using the RFC 6962 Section 2.1.4.2 algorithm.
    pub fn verify(
        &self,
        old_version: u64,
        new_version: u64,
        old_log_root: &[u8; 32],
        new_log_root: &[u8; 32],
    ) -> Result<(), NameError> {
        if self.old_version != old_version || self.new_version != new_version {
            return Err(NameError::EquivocationDetected);
        }
        if old_version == 0 || old_version > new_version {
            return Err(NameError::EquivocationDetected);
        }
        if self.path.len() > MAX_CONSISTENCY_PROOF_LEN {
            return Err(NameError::InvalidSmtProof);
        }
        if old_version == new_version {
            if !self.path.is_empty() || !rnet_asm::ct_eq_32(old_log_root, new_log_root) {
                return Err(NameError::EquivocationDetected);
            }
            return Ok(());
        }
        if self.path.is_empty() {
            return Err(NameError::EquivocationDetected);
        }

        let mut fn_idx = old_version - 1;
        let mut sn_idx = new_version - 1;
        while (fn_idx & 1) == 1 {
            fn_idx >>= 1;
            sn_idx >>= 1;
        }

        let is_exact_pow2 = old_version.is_power_of_two();
        let (mut fr, mut sr, start_idx) = if is_exact_pow2 {
            (*old_log_root, *old_log_root, 0usize)
        } else {
            (self.path[0], self.path[0], 1usize)
        };

        for c in &self.path[start_idx..] {
            if sn_idx == 0 {
                return Err(NameError::EquivocationDetected);
            }
            if (fn_idx & 1) == 1 || fn_idx == sn_idx {
                fr = sth_log_node_hash(c, &fr);
                sr = sth_log_node_hash(c, &sr);
                while fn_idx != 0 && (fn_idx & 1) == 0 {
                    fn_idx >>= 1;
                    sn_idx >>= 1;
                }
            } else {
                sr = sth_log_node_hash(&sr, c);
            }
            fn_idx >>= 1;
            sn_idx >>= 1;
        }

        if sn_idx != 0 || fn_idx != 0 {
            return Err(NameError::EquivocationDetected);
        }
        if !rnet_asm::ct_eq_32(&fr, old_log_root) || !rnet_asm::ct_eq_32(&sr, new_log_root) {
            return Err(NameError::EquivocationDetected);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        if self.path.len() > MAX_CONSISTENCY_PROOF_LEN {
            return Err(NameError::InvalidSmtProof);
        }
        let mut w = WireWriter::with_max_len(64 + 32 * MAX_CONSISTENCY_PROOF_LEN);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_CONSISTENCY_PROOF)?;
        w.write_u64(self.old_version)?;
        w.write_u64(self.new_version)?;
        w.write_u16(self.path.len() as u16)?;
        for h in &self.path {
            w.write_bytes(h)?;
        }
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        if r.read_u8()? != WIRE_TAG_CONSISTENCY_PROOF {
            return Err(NameError::MalformedPacket("unexpected consistency proof tag"));
        }
        let old_version = r.read_u64()?;
        let new_version = r.read_u64()?;
        let len = r.read_u16()? as usize;
        if len > MAX_CONSISTENCY_PROOF_LEN || len.saturating_mul(32) > r.remaining() {
            return Err(NameError::InvalidSmtProof);
        }
        let mut path = Vec::with_capacity(len);
        for _ in 0..len {
            path.push(r.read_array::<32>()?);
        }
        r.finish()?;
        Ok(Self {
            old_version,
            new_version,
            path,
        })
    }
}

// =========================================================================
// 4. Witness Quorum Policy, SignedTreeHead (STH) & Equivocation Detection
// =========================================================================

/// Strict-majority witness quorum policy (`2 * threshold > witnesses.len()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessPolicy {
    pub witnesses: Vec<[u8; 32]>,
    pub threshold: usize,
}

impl WitnessPolicy {
    /// Create a validated witness quorum policy enforcing strict majority intersection
    /// (`threshold * 2 > witnesses.len()`), deduplicated valid Ed25519 keys, and `<= 64` witnesses.
    pub fn new(witnesses: Vec<[u8; 32]>, threshold: usize) -> Result<Self, NameError> {
        if witnesses.is_empty() || witnesses.len() > MAX_WITNESSES {
            return Err(NameError::InvalidPolicy(
                "witness set size must be 1..=64",
            ));
        }
        let mut unique = BTreeSet::new();
        for wk in &witnesses {
            VerifyingKey::from_bytes(wk)
                .map_err(|_| NameError::InvalidPolicy("invalid witness Ed25519 key"))?;
            if !unique.insert(*wk) {
                return Err(NameError::InvalidPolicy("duplicate witness key"));
            }
        }
        if threshold == 0 || threshold > witnesses.len() || threshold * 2 <= witnesses.len() {
            return Err(NameError::InvalidPolicy(
                "witness threshold must satisfy 2 * threshold > N",
            ));
        }
        Ok(Self {
            witnesses,
            threshold,
        })
    }

    pub fn contains(&self, witness_pub: &[u8; 32]) -> bool {
        self.witnesses
            .iter()
            .any(|w| rnet_asm::ct_eq_32(w, witness_pub))
    }
}

/// Co-signature produced by an independent witness over a zone's `SignedTreeHead`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessSignature {
    pub witness_pub: [u8; 32],
    pub signature: [u8; 64],
}

/// Witness-quorum co-signed Sparse Merkle Tree Head (`SEC-NAME-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTreeHead {
    pub zone_key: ZoneKey,
    pub tree_version: u64,
    pub epoch: Epoch,
    pub epoch_salt: [u8; 32],
    pub smt_root: [u8; 32],
    pub prev_smt_root: [u8; 32],
    pub log_root: [u8; 32],
    /// RFC 6962 rightmost-leaf inclusion proof binding `self.log_leaf_hash()` into `self.log_root`
    /// for EVERY `tree_version >= 1` (`popcount(tree_version - 1) <= 64` left peaks).
    pub log_tip_proof: Vec<[u8; 32]>,
    pub timestamp_unix: u64,
    pub zone_signature: [u8; 64],
    pub witness_sigs: Vec<WitnessSignature>,
}

impl SignedTreeHead {
    /// Canonical big-endian body bytes signed by the zone and all witnesses.
    pub fn canonical_body(&self) -> Result<Vec<u8>, NameError> {
        if self.tree_version == 0 {
            return Err(NameError::MalformedPacket("STH tree_version must be >= 1"));
        }
        if self.tree_version == 1 && !rnet_asm::ct_eq_32(&self.prev_smt_root, &[0u8; 32]) {
            return Err(NameError::MalformedPacket(
                "genesis STH prev_smt_root must be zero",
            ));
        }
        if self.log_tip_proof.len() > MAX_CONSISTENCY_PROOF_LEN {
            return Err(NameError::InvalidSmtProof);
        }
        let mut w = WireWriter::with_max_len(256 + 32 * MAX_CONSISTENCY_PROOF_LEN);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_STH_BODY)?;
        w.write_bytes(&self.zone_key.0)?;
        w.write_u64(self.tree_version)?;
        w.write_epoch(self.epoch)?;
        w.write_bytes(&self.epoch_salt)?;
        w.write_bytes(&self.smt_root)?;
        w.write_bytes(&self.prev_smt_root)?;
        w.write_bytes(&self.log_root)?;
        w.write_u8(self.log_tip_proof.len() as u8)?;
        for h in &self.log_tip_proof {
            w.write_bytes(h)?;
        }
        w.write_u64(self.timestamp_unix)?;
        Ok(w.into_vec())
    }

    /// Cryptographically verify that `self.log_leaf_hash()` (binding `smt_root`, `epoch`,
    /// `epoch_salt`, and `tree_version`) is committed as the `tree_version`-th leaf of `self.log_root`.
    pub fn verify_log_tip_binding(&self) -> Result<(), NameError> {
        let leaf = self.log_leaf_hash();
        SthLog::verify_tip_inclusion(
            self.tree_version,
            &leaf,
            &self.log_root,
            &self.log_tip_proof,
        )
    }

    /// Create a zone-signed tree head (before collecting witness co-signatures).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_zone(
        zone_identity: &RnetIdentity,
        tree_version: u64,
        epoch: Epoch,
        epoch_salt: [u8; 32],
        smt_root: [u8; 32],
        prev_smt_root: [u8; 32],
        log_root: [u8; 32],
        log_tip_proof: Vec<[u8; 32]>,
        timestamp_unix: u64,
    ) -> Result<Self, NameError> {
        let mut sth = Self {
            zone_key: ZoneKey::from_identity(zone_identity),
            tree_version,
            epoch,
            epoch_salt,
            smt_root,
            prev_smt_root,
            log_root,
            log_tip_proof,
            timestamp_unix,
            zone_signature: [0u8; 64],
            witness_sigs: Vec::new(),
        };
        sth.verify_log_tip_binding()?;
        let body = sth.canonical_body()?;
        sth.zone_signature = zone_identity.sign(b"rnet-v1:name:sth-zone", &body)?;
        Ok(sth)
    }

    /// Verify the zone's Ed25519 signature AND cryptographic tip-leaf binding
    /// of `smt_root` inside `log_root` (`verify_strict`, `SEC-NAME-03`).
    pub fn verify_zone_signature(&self, expected_zone: &ZoneKey) -> Result<(), NameError> {
        if !self.zone_key.ct_eq(expected_zone) {
            return Err(NameError::AuthenticationFailed);
        }
        self.zone_key.validate()?;
        let body = self.canonical_body()?;
        if !verify_sig(
            &self.zone_key.0,
            b"rnet-v1:name:sth-zone",
            &body,
            &self.zone_signature,
        ) {
            return Err(NameError::AuthenticationFailed);
        }
        self.verify_log_tip_binding()?;
        Ok(())
    }

    /// Verify BOTH the zone Ed25519 signature AND a strict-majority witness quorum
    /// under `policy` (`SEC-NAME-03`).
    ///
    /// Rejects duplicate witness keys, invalid/forged witness signatures, unknown
    /// witnesses padding quorum, and under-quorum STHs fail-closed.
    pub fn verify_with_quorum(
        &self,
        expected_zone: &ZoneKey,
        policy: &WitnessPolicy,
    ) -> Result<(), NameError> {
        self.verify_zone_signature(expected_zone)?;
        if self.witness_sigs.len() > MAX_WITNESSES {
            return Err(NameError::MalformedPacket("excessive witness signatures"));
        }
        let body = self.canonical_body()?;
        let mut seen = BTreeSet::new();
        let mut trusted_valid = 0usize;

        for ws in &self.witness_sigs {
            if !seen.insert(ws.witness_pub) {
                return Err(NameError::InsufficientWitnessQuorum);
            }
            if !verify_sig(
                &ws.witness_pub,
                b"rnet-v1:name:sth-witness",
                &body,
                &ws.signature,
            ) {
                return Err(NameError::AuthenticationFailed);
            }
            if policy.contains(&ws.witness_pub) {
                trusted_valid += 1;
            }
        }
        if trusted_valid < policy.threshold {
            return Err(NameError::InsufficientWitnessQuorum);
        }
        Ok(())
    }

    /// Compute this STH's append-only log leaf hash.
    pub fn log_leaf_hash(&self) -> [u8; 32] {
        sth_log_leaf_hash(
            &self.zone_key,
            self.tree_version,
            self.epoch,
            &self.epoch_salt,
            &self.smt_root,
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        if self.witness_sigs.len() > MAX_WITNESSES
            || self.log_tip_proof.len() > MAX_CONSISTENCY_PROOF_LEN
        {
            return Err(NameError::MalformedPacket("excessive STH proof or witness signatures"));
        }
        let mut w = WireWriter::with_max_len(
            256 + 64 + MAX_CONSISTENCY_PROOF_LEN * 32 + MAX_WITNESSES * 96,
        );
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_SIGNED_STH)?;
        w.write_bytes(&self.zone_key.0)?;
        w.write_u64(self.tree_version)?;
        w.write_epoch(self.epoch)?;
        w.write_bytes(&self.epoch_salt)?;
        w.write_bytes(&self.smt_root)?;
        w.write_bytes(&self.prev_smt_root)?;
        w.write_bytes(&self.log_root)?;
        w.write_u8(self.log_tip_proof.len() as u8)?;
        for h in &self.log_tip_proof {
            w.write_bytes(h)?;
        }
        w.write_u64(self.timestamp_unix)?;
        w.write_bytes(&self.zone_signature)?;
        w.write_u8(self.witness_sigs.len() as u8)?;
        for ws in &self.witness_sigs {
            w.write_bytes(&ws.witness_pub)?;
            w.write_bytes(&ws.signature)?;
        }
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        if r.read_u8()? != WIRE_TAG_SIGNED_STH {
            return Err(NameError::MalformedPacket("unexpected STH tag"));
        }
        let zone_key = ZoneKey::from_bytes(r.read_array::<32>()?)?;
        let tree_version = r.read_u64()?;
        let epoch = r.read_epoch()?;
        let epoch_salt = r.read_array::<32>()?;
        let smt_root = r.read_array::<32>()?;
        let prev_smt_root = r.read_array::<32>()?;
        let log_root = r.read_array::<32>()?;
        let tip_len = r.read_u8()? as usize;
        if tip_len > MAX_CONSISTENCY_PROOF_LEN || tip_len.saturating_mul(32) > r.remaining() {
            return Err(NameError::InvalidSmtProof);
        }
        let mut log_tip_proof = Vec::with_capacity(tip_len);
        for _ in 0..tip_len {
            log_tip_proof.push(r.read_array::<32>()?);
        }
        let timestamp_unix = r.read_u64()?;
        let zone_signature = r.read_array::<64>()?;
        let wlen = r.read_u8()? as usize;
        if wlen > MAX_WITNESSES || wlen.saturating_mul(96) > r.remaining() {
            return Err(NameError::MalformedPacket("witness count exceeds limit"));
        }
        let mut witness_sigs = Vec::with_capacity(wlen);
        for _ in 0..wlen {
            let witness_pub = r.read_array::<32>()?;
            let signature = r.read_array::<64>()?;
            witness_sigs.push(WitnessSignature {
                witness_pub,
                signature,
            });
        }
        r.finish()?;
        let sth = Self {
            zone_key,
            tree_version,
            epoch,
            epoch_salt,
            smt_root,
            prev_smt_root,
            log_root,
            log_tip_proof,
            timestamp_unix,
            zone_signature,
            witness_sigs,
        };
        let _ = sth.canonical_body()?;
        Ok(sth)
    }

    /// Strictly validate every witness signature in `self.witness_sigs` (deduplicated,
    /// `<= MAX_WITNESSES`, each Ed25519 `verify_strict` valid over `canonical_body`).
    pub fn verify_all_witness_signatures_well_formed(&self) -> Result<(), NameError> {
        if self.witness_sigs.len() > MAX_WITNESSES {
            return Err(NameError::MalformedPacket("excessive witness signatures"));
        }
        let body = self.canonical_body()?;
        let mut seen = BTreeSet::new();
        for ws in &self.witness_sigs {
            if !seen.insert(ws.witness_pub) {
                return Err(NameError::InsufficientWitnessQuorum);
            }
            if !verify_sig(
                &ws.witness_pub,
                b"rnet-v1:name:sth-witness",
                &body,
                &ws.signature,
            ) {
                return Err(NameError::AuthenticationFailed);
            }
        }
        Ok(())
    }
}

/// Cryptographic proof of zone split-view equivocation between two zone-signed STHs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub zone_key: ZoneKey,
    pub sth_a: SignedTreeHead,
    pub sth_b: SignedTreeHead,
}

/// Compare two zone-signed STHs for the same zone and verify append-only consistency.
///
/// Returns `Err(NameError::EquivocationDetected)` if:
/// - Both STHs carry valid zone signatures for the same `tree_version` with
///   conflicting `smt_root`, `log_root`, or `epoch_salt`, OR
/// - The newer STH fails RFC 6962 consistency proof verification against the older STH.
pub fn verify_sth_consistency(
    older: &SignedTreeHead,
    newer: &SignedTreeHead,
    proof: Option<&ConsistencyProof>,
) -> Result<(), NameError> {
    if !older.zone_key.ct_eq(&newer.zone_key) {
        return Err(NameError::AuthenticationFailed);
    }
    older.verify_zone_signature(&older.zone_key)?;
    newer.verify_zone_signature(&older.zone_key)?;

    if newer.tree_version < older.tree_version {
        return Err(NameError::RollbackDetected);
    }
    if newer.tree_version == older.tree_version {
        let same_smt = rnet_asm::ct_eq_32(&older.smt_root, &newer.smt_root);
        let same_log = rnet_asm::ct_eq_32(&older.log_root, &newer.log_root);
        let same_salt = rnet_asm::ct_eq_32(&older.epoch_salt, &newer.epoch_salt);
        if !same_smt || !same_log || !same_salt || older.epoch != newer.epoch {
            return Err(NameError::EquivocationDetected);
        }
        return Ok(());
    }
    let p = proof.ok_or(NameError::EquivocationDetected)?;
    p.verify(
        older.tree_version,
        newer.tree_version,
        &older.log_root,
        &newer.log_root,
    )
}

#[derive(Clone, Debug)]
struct WitnessZoneState {
    last_version: u64,
    last_smt_root: [u8; 32],
    last_log_root: [u8; 32],
    last_epoch: Epoch,
    last_epoch_salt: [u8; 32],
}

/// Independent transparency witness that refuses to co-sign rollbacks or
/// split-view forked zone histories (`SEC-NAME-03`).
pub struct WitnessNode {
    identity: RnetIdentity,
    zone_states: BTreeMap<ZoneKey, WitnessZoneState>,
    max_tracked_zones: usize,
}

impl fmt::Debug for WitnessNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessNode")
            .field("witness_pub", &hex::encode(self.identity.ed25519_pub()))
            .field("tracked_zones", &self.zone_states.len())
            .finish()
    }
}

impl WitnessNode {
    /// Construct a witness node backed by `identity` (use `RnetIdentity::generate()` in production).
    pub fn new(identity: RnetIdentity) -> Self {
        Self {
            identity,
            zone_states: BTreeMap::new(),
            max_tracked_zones: 4_096,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.identity.ed25519_pub()
    }

    /// Inspect a zone-signed `SignedTreeHead` (plus optional `ConsistencyProof` for
    /// `tree_version > last_version`), reject any rollback or split-view fork, and
    /// return a domain-separated witness Ed25519 co-signature.
    pub fn cosign_sth(
        &mut self,
        sth: &SignedTreeHead,
        consistency: Option<&ConsistencyProof>,
    ) -> Result<WitnessSignature, NameError> {
        sth.verify_zone_signature(&sth.zone_key)?;

        if let Some(prev) = self.zone_states.get(&sth.zone_key) {
            if sth.tree_version < prev.last_version {
                return Err(NameError::RollbackDetected);
            }
            if sth.tree_version == prev.last_version {
                let same = rnet_asm::ct_eq_32(&prev.last_smt_root, &sth.smt_root)
                    && rnet_asm::ct_eq_32(&prev.last_log_root, &sth.log_root)
                    && rnet_asm::ct_eq_32(&prev.last_epoch_salt, &sth.epoch_salt)
                    && prev.last_epoch == sth.epoch;
                if !same {
                    return Err(NameError::EquivocationDetected);
                }
            } else {
                // Verify monotonic epoch and RFC 6962 append-only log consistency
                if sth.epoch < prev.last_epoch {
                    return Err(NameError::RollbackDetected);
                }
                if sth.tree_version == prev.last_version + 1
                    && !rnet_asm::ct_eq_32(&sth.prev_smt_root, &prev.last_smt_root)
                {
                    return Err(NameError::EquivocationDetected);
                }
                let cp = consistency.ok_or(NameError::EquivocationDetected)?;
                cp.verify(
                    prev.last_version,
                    sth.tree_version,
                    &prev.last_log_root,
                    &sth.log_root,
                )?;
            }
        } else {
            if self.zone_states.len() >= self.max_tracked_zones {
                return Err(NameError::CapacityExceeded);
            }
            // Genesis check: if tree_version == 1, log_root MUST equal the single leaf hash!
            if sth.tree_version == 1 {
                let expected_leaf = sth.log_leaf_hash();
                if !rnet_asm::ct_eq_32(&sth.log_root, &expected_leaf) {
                    return Err(NameError::InvalidSmtProof);
                }
            }
        }

        let body = sth.canonical_body()?;
        let signature = self.identity.sign(b"rnet-v1:name:sth-witness", &body)?;

        self.zone_states.insert(
            sth.zone_key,
            WitnessZoneState {
                last_version: sth.tree_version,
                last_smt_root: sth.smt_root,
                last_log_root: sth.log_root,
                last_epoch: sth.epoch,
                last_epoch_salt: sth.epoch_salt,
            },
        );

        Ok(WitnessSignature {
            witness_pub: self.identity.ed25519_pub(),
            signature,
        })
    }
}

// =========================================================================
// 5. Encrypted-Box Payload Bundle (`ZoneEntry` + `SmtProof` + `sth_version`)
// =========================================================================

/// Plaintext payload sealed inside an `EncryptedRecordBox` on the blinded DHT.
///
/// Carrying the `SmtProof` inside the AEAD box prevents DHT storage peers from
/// learning even the `label_hash` or SMT path of a stored record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRecordBundle {
    pub entry: ZoneEntry,
    pub smt_proof: SmtProof,
    pub sth_tree_version: u64,
}

impl SignedRecordBundle {
    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        let entry_bytes = self.entry.encode()?;
        let proof_bytes = self.smt_proof.encode()?;
        let mut w = WireWriter::with_max_len(7_800);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_RECORD_BUNDLE)?;
        w.write_u64(self.sth_tree_version)?;
        w.write_len_prefixed_u16(&entry_bytes)?;
        w.write_len_prefixed_u16(&proof_bytes)?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        if r.read_u8()? != WIRE_TAG_RECORD_BUNDLE {
            return Err(NameError::MalformedPacket("unexpected record bundle tag"));
        }
        let sth_tree_version = r.read_u64()?;
        let entry_bytes = r.read_len_prefixed_u16(4300)?;
        let proof_bytes = r.read_len_prefixed_u16(3400)?;
        r.finish()?;
        let entry = ZoneEntry::decode(entry_bytes)?;
        let smt_proof = SmtProof::decode(proof_bytes)?;
        Ok(Self {
            entry,
            smt_proof,
            sth_tree_version,
        })
    }
}
