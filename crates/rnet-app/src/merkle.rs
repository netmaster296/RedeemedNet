//! Domain-separated BLAKE3 content-addressed Merkle trees and incremental
//! per-chunk streaming verification (`SEC-APP-03`).
//!
//! Cryptographic commitments:
//! - Leaf hash:
//!   `BLAKE3("rnet-v1:app:merkle-leaf\x00" || chunk_index:u64_be || chunk_len:u32_be || chunk_bytes)`
//! - Internal hash:
//!   `BLAKE3("rnet-v1:app:merkle-node\x01" || left:32B || right:32B)`
//! - Empty-object tree root:
//!   `BLAKE3("rnet-v1:app:merkle-empty\x02")`
//! - Root commitment:
//!   `BLAKE3("rnet-v1:app:merkle-root\x03" || total_len:u64_be || chunk_size:u32_be || tree_root:32B)`
//!
//! Odd rightmost nodes at any tree level are promoted without duplication
//! (immune to Bitcoin CVE-2012-2459 duplicate-tail second-preimages).

use rnet_core::{WireReader, WireWriter};

use crate::error::AppError;

/// Default chunk size (4 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 4096;
/// Minimum permitted chunk size (16 bytes).
pub const MIN_CHUNK_SIZE: u32 = 16;
/// Maximum permitted chunk size (64 KiB).
pub const MAX_CHUNK_SIZE: u32 = 64 * 1024;
/// Maximum Merkle inclusion proof sibling depth (40 levels supports 2^40 chunks).
pub const MAX_MERKLE_PROOF_SIBLINGS: usize = 40;
/// Maximum in-memory object size for `MerkleObject::from_bytes` (16 MiB).
pub const MAX_OBJECT_LEN: usize = 16 * 1024 * 1024;
/// Wire length of a fixed `MerkleManifest` (32 + 32 + 8 + 4 = 76 bytes).
pub const MERKLE_MANIFEST_LEN: usize = 76;

const DOMAIN_MERKLE_LEAF: &[u8] = b"rnet-v1:app:merkle-leaf\x00";
const DOMAIN_MERKLE_NODE: &[u8] = b"rnet-v1:app:merkle-node\x01";
const DOMAIN_MERKLE_EMPTY: &[u8] = b"rnet-v1:app:merkle-empty\x02";
const DOMAIN_MERKLE_ROOT: &[u8] = b"rnet-v1:app:merkle-root\x03";

/// Compute the domain-separated BLAKE3 leaf digest binding chunk index,
/// chunk length, and payload bytes.
pub fn hash_leaf(chunk_index: u64, chunk_bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_MERKLE_LEAF);
    h.update(&chunk_index.to_be_bytes());
    let len_u32 = u32::try_from(chunk_bytes.len()).unwrap_or(u32::MAX);
    h.update(&len_u32.to_be_bytes());
    h.update(chunk_bytes);
    *h.finalize().as_bytes()
}

/// Compute the domain-separated BLAKE3 internal node digest over two 32-byte
/// child digests.
pub fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_MERKLE_NODE);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Canonical tree root hash for an empty (`0`-byte) object.
pub fn hash_empty() -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_MERKLE_EMPTY);
    *h.finalize().as_bytes()
}

/// Compute the root commitment binding `total_len`, `chunk_size`, and
/// `tree_root` (`SEC-APP-03`).
pub fn hash_root(total_len: u64, chunk_size: u32, tree_root: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_MERKLE_ROOT);
    h.update(&total_len.to_be_bytes());
    h.update(&chunk_size.to_be_bytes());
    h.update(tree_root);
    *h.finalize().as_bytes()
}

/// Authenticated metadata header anchoring an incremental Merkle stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerkleManifest {
    /// Content address: `hash_root(total_len, chunk_size, tree_root)`.
    pub root_commitment: [u8; 32],
    /// Root digest of the binary Merkle tree over all chunks.
    pub tree_root: [u8; 32],
    /// Exact total byte length of the content-addressed object.
    pub total_len: u64,
    /// Fixed chunk size in bytes (`MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE`).
    pub chunk_size: u32,
}

impl MerkleManifest {
    /// Total number of chunks required for `total_len` bytes at `chunk_size`.
    pub fn chunk_count(&self) -> Result<u64, AppError> {
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(AppError::IntegrityFailed);
        }
        if self.total_len == 0 {
            return Ok(0);
        }
        Ok(self.total_len.div_ceil(self.chunk_size as u64))
    }

    /// Verify internal self-consistency of this manifest (and optional match
    /// against an expected `root_commitment`) in constant time.
    pub fn verify(&self, expected_root: Option<&[u8; 32]>) -> Result<(), AppError> {
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(AppError::IntegrityFailed);
        }
        if self.total_len == 0 {
            let empty = hash_empty();
            if !rnet_asm::ct_eq_32(&self.tree_root, &empty) {
                return Err(AppError::IntegrityFailed);
            }
        }
        let recomputed = hash_root(self.total_len, self.chunk_size, &self.tree_root);
        let self_ok = rnet_asm::ct_eq_32(&recomputed, &self.root_commitment);
        let exp_ok = match expected_root {
            Some(exp) => rnet_asm::ct_eq_32(&self.root_commitment, exp),
            None => true,
        };
        if !(self_ok & exp_ok) {
            return Err(AppError::IntegrityFailed);
        }
        Ok(())
    }

    /// Encode this manifest into canonical big-endian wire bytes (76 bytes).
    pub fn encode(&self) -> Result<Vec<u8>, AppError> {
        let mut w = WireWriter::with_max_len(MERKLE_MANIFEST_LEN);
        self.write_to(&mut w)?;
        Ok(w.into_vec())
    }

    /// Write this manifest into an existing `WireWriter`.
    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), AppError> {
        w.write_bytes(&self.root_commitment)?;
        w.write_bytes(&self.tree_root)?;
        w.write_u64(self.total_len)?;
        w.write_u32(self.chunk_size)?;
        Ok(())
    }

    /// Decode a standalone `MerkleManifest` and reject trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        let mut r = WireReader::new(bytes);
        let manifest = Self::read_from(&mut r)?;
        r.finish()?;
        Ok(manifest)
    }

    /// Read a `MerkleManifest` from an active `WireReader`.
    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, AppError> {
        let root_commitment = r.read_array::<32>()?;
        let tree_root = r.read_array::<32>()?;
        let total_len = r.read_u64()?;
        let chunk_size = r.read_u32()?;
        Ok(Self {
            root_commitment,
            tree_root,
            total_len,
            chunk_size,
        })
    }
}

/// A single chunk paired with its Merkle sibling inclusion path.
///
/// Scrubs `chunk_data` via `rnet_asm::secure_zero` on `Drop` so sensitive
/// proxied payloads or tokens chunked into Merkle proofs never linger in RAM
/// (`SEC-CORE-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleChunkProof {
    pub chunk_index: u64,
    pub chunk_data: Vec<u8>,
    pub siblings: Vec<[u8; 32]>,
}

impl Drop for MerkleChunkProof {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.chunk_data);
    }
}

impl MerkleChunkProof {
    /// Encode this chunk proof into canonical big-endian wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, AppError> {
        if self.siblings.len() > MAX_MERKLE_PROOF_SIBLINGS {
            return Err(AppError::LimitExceeded);
        }
        if self.chunk_data.len() > MAX_CHUNK_SIZE as usize {
            return Err(AppError::LimitExceeded);
        }
        let cap = 8 + 4 + self.chunk_data.len() + 2 + self.siblings.len() * 32;
        let mut w = WireWriter::with_max_len(cap);
        self.write_to(&mut w)?;
        Ok(w.into_vec())
    }

    /// Write this chunk proof into an existing `WireWriter`.
    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), AppError> {
        if self.siblings.len() > MAX_MERKLE_PROOF_SIBLINGS {
            return Err(AppError::LimitExceeded);
        }
        if self.chunk_data.len() > MAX_CHUNK_SIZE as usize {
            return Err(AppError::LimitExceeded);
        }
        w.write_u64(self.chunk_index)?;
        w.write_len_prefixed_u32(&self.chunk_data)?;
        w.write_u16(self.siblings.len() as u16)?;
        for sib in &self.siblings {
            w.write_bytes(sib)?;
        }
        Ok(())
    }

    /// Decode a standalone `MerkleChunkProof` with strict pre-allocation bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        let mut r = WireReader::new(bytes);
        let proof = Self::read_from(&mut r)?;
        r.finish()?;
        Ok(proof)
    }

    /// Read a `MerkleChunkProof` from an active `WireReader` with pre-allocation bounds.
    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, AppError> {
        let chunk_index = r.read_u64()?;
        let data = r.read_len_prefixed_u32(MAX_CHUNK_SIZE as usize)?;
        let sib_count = r.read_u16()? as usize;
        if sib_count > MAX_MERKLE_PROOF_SIBLINGS {
            return Err(AppError::LimitExceeded);
        }
        let needed_bytes = sib_count.checked_mul(32).ok_or(AppError::LimitExceeded)?;
        if needed_bytes > r.remaining() {
            return Err(AppError::MalformedFrame);
        }
        let mut siblings = Vec::with_capacity(sib_count);
        for _ in 0..sib_count {
            siblings.push(r.read_array::<32>()?);
        }
        Ok(Self {
            chunk_index,
            chunk_data: data.to_vec(),
            siblings,
        })
    }
}

/// Content-addressed object split into fixed chunks with a precomputed
/// domain-separated BLAKE3 Merkle tree.
///
/// Scrubs `data` via `rnet_asm::secure_zero` on `Drop` (`SEC-CORE-06`).
#[derive(Clone, Debug)]
pub struct MerkleObject {
    data: Vec<u8>,
    manifest: MerkleManifest,
    /// `levels[0]` holds leaf hashes; `levels.last()` holds `[tree_root]`.
    levels: Vec<Vec<[u8; 32]>>,
}

impl Drop for MerkleObject {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.data);
    }
}

impl MerkleObject {
    /// Build a `MerkleObject` from raw bytes and bounded `chunk_size`.
    pub fn from_bytes(mut data: Vec<u8>, chunk_size: u32) -> Result<Self, AppError> {
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            rnet_asm::secure_zero(&mut data);
            return Err(AppError::InvalidParameter(
                "chunk_size must be in MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE",
            ));
        }
        if data.len() > MAX_OBJECT_LEN {
            rnet_asm::secure_zero(&mut data);
            return Err(AppError::LimitExceeded);
        }
        let total_len = data.len() as u64;
        if data.is_empty() {
            let tree_root = hash_empty();
            let root_commitment = hash_root(0, chunk_size, &tree_root);
            return Ok(Self {
                data,
                manifest: MerkleManifest {
                    root_commitment,
                    tree_root,
                    total_len: 0,
                    chunk_size,
                },
                levels: Vec::new(),
            });
        }

        let cs = chunk_size as usize;
        let leaf_count = data.len().div_ceil(cs);
        let mut leaves = Vec::with_capacity(leaf_count);
        for (i, chunk) in data.chunks(cs).enumerate() {
            leaves.push(hash_leaf(i as u64, chunk));
        }

        let mut levels = Vec::new();
        levels.push(leaves);
        while let Some(cur) = levels.last() {
            if cur.len() <= 1 {
                break;
            }
            let next_len = cur.len().div_ceil(2);
            let mut next = Vec::with_capacity(next_len);
            let mut i = 0usize;
            while i < cur.len() {
                if i + 1 < cur.len() {
                    next.push(hash_internal(&cur[i], &cur[i + 1]));
                } else {
                    // Promote unpaired rightmost node directly (no duplication).
                    next.push(cur[i]);
                }
                i += 2;
            }
            levels.push(next);
        }

        let tree_root = levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or_else(hash_empty);
        let root_commitment = hash_root(total_len, chunk_size, &tree_root);

        Ok(Self {
            data,
            manifest: MerkleManifest {
                root_commitment,
                tree_root,
                total_len,
                chunk_size,
            },
            levels,
        })
    }

    /// Build a `MerkleObject` using `DEFAULT_CHUNK_SIZE` (4 KiB).
    pub fn from_bytes_default(data: Vec<u8>) -> Result<Self, AppError> {
        Self::from_bytes(data, DEFAULT_CHUNK_SIZE)
    }

    #[inline]
    pub fn manifest(&self) -> MerkleManifest {
        self.manifest
    }

    #[inline]
    pub fn root_commitment(&self) -> [u8; 32] {
        self.manifest.root_commitment
    }

    #[inline]
    pub fn tree_root(&self) -> [u8; 32] {
        self.manifest.tree_root
    }

    #[inline]
    pub fn total_len(&self) -> u64 {
        self.manifest.total_len
    }

    #[inline]
    pub fn chunk_size(&self) -> u32 {
        self.manifest.chunk_size
    }

    #[inline]
    pub fn chunk_count(&self) -> u64 {
        self.levels.first().map(|l| l.len() as u64).unwrap_or(0)
    }

    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Generate the sibling inclusion proof for chunk `chunk_index`.
    pub fn proof_for_chunk(&self, chunk_index: u64) -> Result<MerkleChunkProof, AppError> {
        let count = self.chunk_count();
        if chunk_index >= count {
            return Err(AppError::NotFound);
        }
        let idx = usize::try_from(chunk_index).map_err(|_| AppError::NotFound)?;
        let cs = self.manifest.chunk_size as usize;
        let start = idx.checked_mul(cs).ok_or(AppError::NotFound)?;
        let end = start.saturating_add(cs).min(self.data.len());
        let chunk_data = self.data.get(start..end).ok_or(AppError::NotFound)?.to_vec();

        let mut siblings = Vec::with_capacity(self.levels.len());
        let mut pos = idx;
        for level in &self.levels {
            if level.len() <= 1 {
                break;
            }
            if pos % 2 == 1 {
                siblings.push(level[pos - 1]);
            } else if pos + 1 < level.len() {
                siblings.push(level[pos + 1]);
            }
            pos /= 2;
        }

        Ok(MerkleChunkProof {
            chunk_index,
            chunk_data,
            siblings,
        })
    }

    /// Generate ordered inclusion proofs for every chunk `0..chunk_count()`.
    pub fn all_chunk_proofs(&self) -> Result<Vec<MerkleChunkProof>, AppError> {
        let count = self.chunk_count();
        let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for i in 0..count {
            out.push(self.proof_for_chunk(i)?);
        }
        Ok(out)
    }
}

/// Incremental per-chunk verifier (`SEC-APP-03`).
///
/// Validates EVERY chunk's index, exact expected length, and domain-separated
/// BLAKE3 sibling inclusion path BEFORE delivering those bytes to the caller.
/// Rejects 1-bit chunk flips, sibling tamper, tail truncation, chunk `i <-> j`
/// swaps, and leaf-as-internal substitutions with zero unverified byte delivery.
#[derive(Clone, Debug)]
pub struct IncrementalMerkleVerifier {
    manifest: MerkleManifest,
    expected_chunks: u64,
    next_chunk_index: u64,
    verified_bytes: u64,
}

impl IncrementalMerkleVerifier {
    /// Construct a verifier pinned to an authenticated `expected_root_commitment`
    /// and received `manifest`.
    pub fn new(expected_root_commitment: [u8; 32], manifest: MerkleManifest) -> Result<Self, AppError> {
        manifest.verify(Some(&expected_root_commitment))?;
        let expected_chunks = manifest.chunk_count()?;
        Ok(Self {
            manifest,
            expected_chunks,
            next_chunk_index: 0,
            verified_bytes: 0,
        })
    }

    #[inline]
    pub fn manifest(&self) -> MerkleManifest {
        self.manifest
    }

    #[inline]
    pub fn expected_chunks(&self) -> u64 {
        self.expected_chunks
    }

    #[inline]
    pub fn next_chunk_index(&self) -> u64 {
        self.next_chunk_index
    }

    #[inline]
    pub fn verified_bytes(&self) -> u64 {
        self.verified_bytes
    }

    #[inline]
    pub fn is_complete(&self) -> bool {
        self.next_chunk_index == self.expected_chunks && self.verified_bytes == self.manifest.total_len
    }

    /// Expected byte length for chunk `chunk_index` given the authenticated manifest.
    fn expected_len_for_chunk(&self, chunk_index: u64) -> Result<usize, AppError> {
        if chunk_index >= self.expected_chunks {
            return Err(AppError::IntegrityFailed);
        }
        let cs = self.manifest.chunk_size as u64;
        if chunk_index + 1 < self.expected_chunks {
            Ok(cs as usize)
        } else {
            let rem = self.manifest.total_len % cs;
            let last = if rem == 0 { cs } else { rem };
            Ok(last as usize)
        }
    }

    /// Verify a standalone `MerkleChunkProof` against this verifier's
    /// authenticated manifest WITHOUT mutating streaming state.
    pub fn verify_chunk_stateless(&self, proof: &MerkleChunkProof) -> Result<(), AppError> {
        if proof.siblings.len() > MAX_MERKLE_PROOF_SIBLINGS {
            return Err(AppError::LimitExceeded);
        }
        let expected_len = self.expected_len_for_chunk(proof.chunk_index)?;
        if proof.chunk_data.len() != expected_len {
            return Err(AppError::IntegrityFailed);
        }

        let mut cur = hash_leaf(proof.chunk_index, &proof.chunk_data);
        let mut pos = proof.chunk_index;
        let mut level_len = self.expected_chunks;
        let mut sib_iter = proof.siblings.iter();

        while level_len > 1 {
            if pos % 2 == 1 {
                let left = sib_iter.next().ok_or(AppError::IntegrityFailed)?;
                cur = hash_internal(left, &cur);
            } else if pos + 1 < level_len {
                let right = sib_iter.next().ok_or(AppError::IntegrityFailed)?;
                cur = hash_internal(&cur, right);
            }
            pos /= 2;
            level_len = level_len.div_ceil(2);
        }

        // Reject trailing extra siblings (prevents malleable/padded proofs).
        if sib_iter.next().is_some() {
            return Err(AppError::IntegrityFailed);
        }

        if !rnet_asm::ct_eq_32(&cur, &self.manifest.tree_root) {
            return Err(AppError::IntegrityFailed);
        }
        Ok(())
    }

    /// Verify the next sequential chunk BEFORE delivering its bytes.
    ///
    /// On ANY error (tamper, wrong index / swap, wrong length, bad proof),
    /// state is NOT mutated and ZERO bytes are delivered.
    pub fn verify_next_chunk<'a>(&mut self, proof: &'a MerkleChunkProof) -> Result<&'a [u8], AppError> {
        if proof.chunk_index != self.next_chunk_index {
            return Err(AppError::IntegrityFailed);
        }
        self.verify_chunk_stateless(proof)?;
        let next_bytes = self
            .verified_bytes
            .checked_add(proof.chunk_data.len() as u64)
            .ok_or(AppError::IntegrityFailed)?;
        if next_bytes > self.manifest.total_len {
            return Err(AppError::IntegrityFailed);
        }
        self.next_chunk_index += 1;
        self.verified_bytes = next_bytes;
        Ok(&proof.chunk_data)
    }

    /// Finalize the stream, rejecting tail truncation (`SEC-APP-03`).
    pub fn finish(self) -> Result<[u8; 32], AppError> {
        if !self.is_complete() {
            return Err(AppError::IntegrityFailed);
        }
        Ok(self.manifest.root_commitment)
    }
}
