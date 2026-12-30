//! Zero-RAM multi-GB BLAKE3 Merkle streaming file catalog and strict RFC 9110
//! single-range (`206` / `416`) verification engine for `rnet-stream-origin` /
//! `rnet-stream-gateway`.
//!
//! Architecture & Security Guarantees:
//! - Indexes arbitrary-size (`u64`) files on startup by streaming sequentially
//!   through a single reusable `chunk_size` buffer (default `256 KiB` =
//!   `262_144 B`; a 1.42 GB installer requires only ~348 KiB of Merkle tree
//!   hashes in RAM — ZERO full-file RAM retention!).
//! - Domain-separated BLAKE3 Merkle tree (`rnet-v1:stack:stream-leaf\x00`,
//!   `stream-node\x01`, `stream-empty\x02`, `stream-root\x03`) with odd
//!   rightmost-node promotion (immune to duplicate-tail and leaf-as-internal
//!   second-preimage attacks).
//! - Same filesystem hardening as `site_fs.rs`: Linux `O_NOFOLLOW`, Unix
//!   `(dev, ino)` pinning + post-open `(len, mtime)` consistency check +
//!   re-verification of every chunk's leaf digest against the startup Merkle
//!   index BEFORE emitting a `StreamChunkProof`.
//! - Strict RFC 9110 single-range parser (`parse_byte_range`): supports
//!   `bytes=start-end`, `bytes=start-`, `bytes=-suffix`; rejects malformed,
//!   inverted, out-of-bounds, and multi-range DoS lists (`bytes=0-0,1-1,...`)
//!   with zero allocation and zero amplification (`416 Range Not Satisfiable`).
//! - `StreamChunkVerifier` validates EVERY covering 256 KiB chunk against the
//!   authenticated root BEFORE slicing and returning the exact requested bytes!

use core::fmt;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rnet_core::wire::{WireReader, WireWriter};

use crate::site_fs::{content_type_for_path, etag_for, normalize_http_path, MAX_HTTP_PATH_LEN};

/// Default streaming Merkle chunk size (256 KiB).
pub const DEFAULT_STREAM_CHUNK_SIZE: u32 = 262_144;
/// Minimum permitted streaming chunk size (16 bytes, useful for small unit tests).
pub const MIN_STREAM_CHUNK_SIZE: u32 = 16;
/// Maximum permitted streaming chunk size (1 MiB).
pub const MAX_STREAM_CHUNK_SIZE: u32 = 1_048_576;
/// Maximum subdirectory recursion depth permitted under the stream root.
pub const MAX_STREAM_DIR_DEPTH: usize = 16;
/// Maximum number of streamable files indexed per catalog.
pub const MAX_STREAM_FILES: usize = 256;
/// Maximum Merkle sibling depth (48 levels supports up to 2^48 chunks).
pub const MAX_STREAM_MERKLE_SIBLINGS: usize = 48;
/// Default maximum single streamable file size (16 GiB; ~4 MiB Merkle RAM at 256 KiB chunks).
pub const DEFAULT_MAX_STREAM_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Hard ceiling on Merkle chunks per single file (262,144 chunks = 64 GiB at 256 KiB chunks,
/// capping per-file Merkle tree RAM to <= 16 MiB even against malicious sparse files).
pub const HARD_MAX_STREAM_CHUNKS: u64 = 262_144;
/// Hard aggregate ceiling on Merkle chunks across an ENTIRE `StreamFileCatalog`
/// (524,288 chunks = ~32 MiB max aggregate Merkle index RAM, covering up to 128 GiB at 256 KiB chunks).
pub const HARD_MAX_TOTAL_STREAM_CHUNKS: u64 = 524_288;
/// Fixed wire length of `StreamMerkleManifest` (`32 + 32 + 8 + 4 = 76` bytes).
pub const STREAM_MANIFEST_LEN: usize = 76;

const DOMAIN_STREAM_LEAF: &[u8] = b"rnet-v1:stack:stream-leaf\x00";
const DOMAIN_STREAM_NODE: &[u8] = b"rnet-v1:stack:stream-node\x01";
const DOMAIN_STREAM_EMPTY: &[u8] = b"rnet-v1:stack:stream-empty\x02";
const DOMAIN_STREAM_ROOT: &[u8] = b"rnet-v1:stack:stream-root\x03";

/// Compute the domain-separated BLAKE3 leaf digest for a streaming file chunk.
pub fn hash_stream_leaf(chunk_index: u64, chunk_bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_STREAM_LEAF);
    h.update(&chunk_index.to_be_bytes());
    let len_u32 = u32::try_from(chunk_bytes.len()).unwrap_or(u32::MAX);
    h.update(&len_u32.to_be_bytes());
    h.update(chunk_bytes);
    *h.finalize().as_bytes()
}

/// Compute the domain-separated BLAKE3 internal node digest over two children.
pub fn hash_stream_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_STREAM_NODE);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Canonical tree root digest for a 0-byte file.
pub fn hash_stream_empty() -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_STREAM_EMPTY);
    *h.finalize().as_bytes()
}

/// Compute the root commitment binding `total_len`, `chunk_size`, and `tree_root`.
pub fn hash_stream_root(total_len: u64, chunk_size: u32, tree_root: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_STREAM_ROOT);
    h.update(&total_len.to_be_bytes());
    h.update(&chunk_size.to_be_bytes());
    h.update(tree_root);
    *h.finalize().as_bytes()
}

/// Bounded configuration for indexing a `StreamFileCatalog`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamCatalogConfig {
    pub chunk_size: u32,
    pub max_dir_depth: usize,
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_chunks: u64,
}

impl Default for StreamCatalogConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_STREAM_CHUNK_SIZE,
            max_dir_depth: MAX_STREAM_DIR_DEPTH,
            max_files: MAX_STREAM_FILES,
            max_file_bytes: DEFAULT_MAX_STREAM_FILE_BYTES,
            max_total_chunks: HARD_MAX_TOTAL_STREAM_CHUNKS,
        }
    }
}

impl StreamCatalogConfig {
    pub fn validate(&self) -> Result<(), StreamFsError> {
        if !(MIN_STREAM_CHUNK_SIZE..=MAX_STREAM_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(StreamFsError::InvalidConfig("chunk_size out of bounds"));
        }
        if self.max_dir_depth == 0 || self.max_dir_depth > MAX_STREAM_DIR_DEPTH {
            return Err(StreamFsError::InvalidConfig("max_dir_depth out of bounds"));
        }
        if self.max_files == 0 || self.max_files > MAX_STREAM_FILES {
            return Err(StreamFsError::InvalidConfig("max_files out of bounds"));
        }
        let max_by_chunks = HARD_MAX_STREAM_CHUNKS.saturating_mul(u64::from(self.chunk_size));
        if self.max_file_bytes == 0 || self.max_file_bytes > max_by_chunks {
            return Err(StreamFsError::InvalidConfig("max_file_bytes out of bounds"));
        }
        if self.max_total_chunks == 0 || self.max_total_chunks > HARD_MAX_TOTAL_STREAM_CHUNKS {
            return Err(StreamFsError::InvalidConfig(
                "max_total_chunks out of bounds",
            ));
        }
        Ok(())
    }
}

/// Fail-closed errors returned by streaming catalog indexing, chunk reads, and
/// Merkle chunk verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamFsError {
    InvalidConfig(&'static str),
    RootNotDirectory,
    InvalidPath,
    NotFound,
    LimitExceeded(&'static str),
    FileChanged,
    IntegrityFailed,
    MalformedWire,
    IoError(String),
}

impl fmt::Display for StreamFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamFsError::InvalidConfig(msg) => write!(f, "invalid stream config: {msg}"),
            StreamFsError::RootNotDirectory => write!(f, "stream root is not a directory"),
            StreamFsError::InvalidPath => write!(f, "invalid stream request path"),
            StreamFsError::NotFound => write!(f, "stream asset not found"),
            StreamFsError::LimitExceeded(msg) => write!(f, "stream catalog limit exceeded: {msg}"),
            StreamFsError::FileChanged => write!(f, "backing file changed on disk"),
            StreamFsError::IntegrityFailed => write!(f, "stream merkle integrity failed"),
            StreamFsError::MalformedWire => write!(f, "malformed stream wire message"),
            StreamFsError::IoError(msg) => write!(f, "stream filesystem I/O error: {msg}"),
        }
    }
}

impl std::error::Error for StreamFsError {}

/// Authenticated Merkle manifest anchoring a multi-GB streaming file transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamMerkleManifest {
    pub root_commitment: [u8; 32],
    pub tree_root: [u8; 32],
    pub total_len: u64,
    pub chunk_size: u32,
}

impl StreamMerkleManifest {
    /// Total number of chunks required to cover `total_len` bytes.
    pub fn chunk_count(&self) -> Result<u64, StreamFsError> {
        if !(MIN_STREAM_CHUNK_SIZE..=MAX_STREAM_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(StreamFsError::IntegrityFailed);
        }
        if self.total_len == 0 {
            return Ok(0);
        }
        Ok(self.total_len.div_ceil(self.chunk_size as u64))
    }

    /// Expected exact byte length of chunk `chunk_index`.
    pub fn expected_len_for_chunk(&self, chunk_index: u64) -> Result<usize, StreamFsError> {
        let count = self.chunk_count()?;
        if chunk_index >= count {
            return Err(StreamFsError::IntegrityFailed);
        }
        let cs = self.chunk_size as u64;
        if chunk_index + 1 < count {
            Ok(cs as usize)
        } else {
            let rem = self.total_len % cs;
            let last = if rem == 0 { cs } else { rem };
            Ok(last as usize)
        }
    }

    /// Constant-time self-consistency check (and optional match against expected root),
    /// enforcing `chunk_count <= HARD_MAX_STREAM_CHUNKS` (`FINDING-W5-4`).
    pub fn verify(&self, expected_root: Option<&[u8; 32]>) -> Result<(), StreamFsError> {
        if !(MIN_STREAM_CHUNK_SIZE..=MAX_STREAM_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(StreamFsError::IntegrityFailed);
        }
        if self.chunk_count()? > HARD_MAX_STREAM_CHUNKS {
            return Err(StreamFsError::IntegrityFailed);
        }
        if self.total_len == 0 && !rnet_asm::ct_eq_32(&self.tree_root, &hash_stream_empty()) {
            return Err(StreamFsError::IntegrityFailed);
        }
        let recomputed = hash_stream_root(self.total_len, self.chunk_size, &self.tree_root);
        let self_ok = rnet_asm::ct_eq_32(&recomputed, &self.root_commitment);
        let exp_ok = match expected_root {
            Some(exp) => rnet_asm::ct_eq_32(&self.root_commitment, exp),
            None => true,
        };
        if !(self_ok & exp_ok) {
            return Err(StreamFsError::IntegrityFailed);
        }
        Ok(())
    }

    /// Encode into exact 76-byte canonical big-endian wire representation.
    pub fn encode(&self) -> Result<Vec<u8>, StreamFsError> {
        let mut w = WireWriter::with_max_len(STREAM_MANIFEST_LEN);
        w.write_bytes(&self.root_commitment)
            .map_err(|_| StreamFsError::MalformedWire)?;
        w.write_bytes(&self.tree_root)
            .map_err(|_| StreamFsError::MalformedWire)?;
        w.write_u64(self.total_len)
            .map_err(|_| StreamFsError::MalformedWire)?;
        w.write_u32(self.chunk_size)
            .map_err(|_| StreamFsError::MalformedWire)?;
        Ok(w.into_vec())
    }

    /// Decode a standalone 76-byte `StreamMerkleManifest` rejecting trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, StreamFsError> {
        let mut r = WireReader::new(bytes);
        let root_commitment = r
            .read_array::<32>()
            .map_err(|_| StreamFsError::MalformedWire)?;
        let tree_root = r
            .read_array::<32>()
            .map_err(|_| StreamFsError::MalformedWire)?;
        let total_len = r.read_u64().map_err(|_| StreamFsError::MalformedWire)?;
        let chunk_size = r.read_u32().map_err(|_| StreamFsError::MalformedWire)?;
        r.finish().map_err(|_| StreamFsError::MalformedWire)?;
        Ok(Self {
            root_commitment,
            tree_root,
            total_len,
            chunk_size,
        })
    }
}

/// Single on-demand streaming chunk paired with its BLAKE3 Merkle inclusion path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamChunkProof {
    pub chunk_index: u64,
    pub chunk_data: Vec<u8>,
    pub siblings: Vec<[u8; 32]>,
}

impl StreamChunkProof {
    /// Encode into canonical bounded big-endian wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, StreamFsError> {
        if self.siblings.len() > MAX_STREAM_MERKLE_SIBLINGS
            || self.chunk_data.len() > MAX_STREAM_CHUNK_SIZE as usize
        {
            return Err(StreamFsError::LimitExceeded("chunk proof exceeds bounds"));
        }
        let cap = 8 + 4 + self.chunk_data.len() + 2 + self.siblings.len() * 32;
        let mut w = WireWriter::with_max_len(cap);
        w.write_u64(self.chunk_index)
            .map_err(|_| StreamFsError::MalformedWire)?;
        w.write_len_prefixed_u32(&self.chunk_data)
            .map_err(|_| StreamFsError::MalformedWire)?;
        w.write_u16(self.siblings.len() as u16)
            .map_err(|_| StreamFsError::MalformedWire)?;
        for sib in &self.siblings {
            w.write_bytes(sib)
                .map_err(|_| StreamFsError::MalformedWire)?;
        }
        Ok(w.into_vec())
    }

    /// Decode a wire `StreamChunkProof` enforcing strict pre-allocation bounds.
    pub fn decode(bytes: &[u8], max_chunk_size: u32) -> Result<Self, StreamFsError> {
        let cap = (max_chunk_size.min(MAX_STREAM_CHUNK_SIZE)) as usize;
        let mut r = WireReader::new(bytes);
        let chunk_index = r.read_u64().map_err(|_| StreamFsError::MalformedWire)?;
        let data = r
            .read_len_prefixed_u32(cap)
            .map_err(|e| match e {
                rnet_core::WireError::LengthLimitExceeded { .. } => {
                    StreamFsError::LimitExceeded("chunk data exceeds cap")
                }
                _ => StreamFsError::MalformedWire,
            })?;
        let sib_count = r.read_u16().map_err(|_| StreamFsError::MalformedWire)? as usize;
        if sib_count > MAX_STREAM_MERKLE_SIBLINGS {
            return Err(StreamFsError::LimitExceeded("merkle proof too deep"));
        }
        let needed = sib_count
            .checked_mul(32)
            .ok_or(StreamFsError::LimitExceeded("sibling overflow"))?;
        if needed > r.remaining() {
            return Err(StreamFsError::MalformedWire);
        }
        let mut siblings = Vec::with_capacity(sib_count);
        for _ in 0..sib_count {
            siblings.push(
                r.read_array::<32>()
                    .map_err(|_| StreamFsError::MalformedWire)?,
            );
        }
        r.finish().map_err(|_| StreamFsError::MalformedWire)?;
        Ok(Self {
            chunk_index,
            chunk_data: data.to_vec(),
            siblings,
        })
    }
}

/// Inclusive HTTP byte range `[start, end]` (`start <= end < total_len`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    /// Exact number of bytes covered by this inclusive range.
    #[inline]
    pub fn len(self) -> u64 {
        self.end.saturating_sub(self.start).saturating_add(1)
    }

    #[inline]
    pub fn is_empty(self) -> bool {
        false
    }

    /// Format the RFC 9110 `Content-Range` header value (`"bytes start-end/total"`).
    pub fn content_range_header(self, total_len: u64) -> String {
        format!("bytes {}-{}/{}", self.start, self.end, total_len)
    }

    /// Inclusive `(first_chunk, last_chunk)` indices covering this byte range.
    pub fn covering_chunks(self, chunk_size: u32) -> (u64, u64) {
        let cs = u64::from(chunk_size.max(1));
        (self.start / cs, self.end / cs)
    }
}

/// Result of strict RFC 9110 single-range parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeParseResult {
    /// Satisfiable single byte range -> respond `206 Partial Content`.
    Satisfiable(ByteRange),
    /// Malformed, inverted, out-of-bounds, or multi-range DoS -> respond `416 Range Not Satisfiable`.
    Unsatisfiable,
}

/// Format the RFC 9110 `416 Range Not Satisfiable` `Content-Range` header value.
pub fn content_range_unsatisfiable(total_len: u64) -> String {
    format!("bytes */{total_len}")
}

/// Strictly parse an HTTP `Range` header for a resource of `total_len` bytes.
///
/// Supports RFC 9110 single ranges:
/// - `bytes=start-end` (clamps `end` to `total_len - 1` when `start < total_len`)
/// - `bytes=start-`
/// - `bytes=-suffix`
///
/// Rejects empty files, non-`bytes` units, malformed syntax, signed digits,
/// inverted ranges (`start > end`), out-of-bounds starts (`start >= total_len`),
/// `-0` suffix, and multi-range DoS lists (`bytes=0-0,1-1,...`) with ZERO heap
/// allocation and ZERO bandwidth amplification (`416 Range Not Satisfiable`).
pub fn parse_byte_range(header_val: &str, total_len: u64) -> RangeParseResult {
    if total_len == 0 {
        return RangeParseResult::Unsatisfiable;
    }
    let trimmed = header_val.trim();
    if trimmed.len() > 128 || !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return RangeParseResult::Unsatisfiable;
    }
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return RangeParseResult::Unsatisfiable;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return RangeParseResult::Unsatisfiable;
    }
    // Reject multi-range DoS lists (CVE-2011-3192) and whitespace/garbage without allocating.
    if spec.is_empty() || spec.contains(',') || spec.bytes().any(|b| b == b' ' || b == b'\t') {
        return RangeParseResult::Unsatisfiable;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeParseResult::Unsatisfiable;
    };
    // Reject additional '-' characters (e.g., negative numbers or double-dash).
    if end_s.contains('-') {
        return RangeParseResult::Unsatisfiable;
    }

    match (start_s.is_empty(), end_s.is_empty()) {
        (true, true) => RangeParseResult::Unsatisfiable,
        // Suffix range: `bytes=-suffix`
        (true, false) => {
            let Some(suffix) = parse_strict_u64(end_s) else {
                return RangeParseResult::Unsatisfiable;
            };
            if suffix == 0 {
                return RangeParseResult::Unsatisfiable;
            }
            let take = suffix.min(total_len);
            RangeParseResult::Satisfiable(ByteRange {
                start: total_len - take,
                end: total_len - 1,
            })
        }
        // Open-ended range: `bytes=start-`
        (false, true) => {
            let Some(start) = parse_strict_u64(start_s) else {
                return RangeParseResult::Unsatisfiable;
            };
            if start >= total_len {
                return RangeParseResult::Unsatisfiable;
            }
            RangeParseResult::Satisfiable(ByteRange {
                start,
                end: total_len - 1,
            })
        }
        // Closed range: `bytes=start-end`
        (false, false) => {
            let (Some(start), Some(end)) = (parse_strict_u64(start_s), parse_strict_u64(end_s))
            else {
                return RangeParseResult::Unsatisfiable;
            };
            if start > end || start >= total_len {
                return RangeParseResult::Unsatisfiable;
            }
            RangeParseResult::Satisfiable(ByteRange {
                start,
                end: end.min(total_len - 1),
            })
        }
    }
}

/// Incremental per-chunk verifier for full or partial byte-range streaming.
///
/// Validates EVERY covering chunk's index, exact length, and domain-separated
/// BLAKE3 sibling proof against `manifest.tree_root` BEFORE returning the
/// verified byte slice belonging to the requested byte range!
#[derive(Clone, Debug)]
pub struct StreamChunkVerifier {
    manifest: StreamMerkleManifest,
    total_chunks: u64,
    range: Option<ByteRange>,
    next_chunk_index: u64,
    end_chunk_exclusive: u64,
    expected_delivery_bytes: u64,
    delivered_bytes: u64,
}

impl StreamChunkVerifier {
    /// Create a verifier for a full-file sequential stream (`0..total_len`).
    pub fn new(
        expected_root: [u8; 32],
        manifest: StreamMerkleManifest,
    ) -> Result<Self, StreamFsError> {
        manifest.verify(Some(&expected_root))?;
        let total_chunks = manifest.chunk_count()?;
        let range = if manifest.total_len == 0 {
            None
        } else {
            Some(ByteRange {
                start: 0,
                end: manifest.total_len - 1,
            })
        };
        Ok(Self {
            manifest,
            total_chunks,
            range,
            next_chunk_index: 0,
            end_chunk_exclusive: total_chunks,
            expected_delivery_bytes: manifest.total_len,
            delivered_bytes: 0,
        })
    }

    /// Create a verifier for an inclusive byte range `[range.start, range.end]`
    /// inside a larger Merkle-committed file.
    pub fn new_for_range(
        expected_root: [u8; 32],
        manifest: StreamMerkleManifest,
        range: ByteRange,
    ) -> Result<Self, StreamFsError> {
        manifest.verify(Some(&expected_root))?;
        if manifest.total_len == 0 || range.start > range.end || range.end >= manifest.total_len {
            return Err(StreamFsError::IntegrityFailed);
        }
        let total_chunks = manifest.chunk_count()?;
        let (first_chunk, last_chunk) = range.covering_chunks(manifest.chunk_size);
        let end_chunk_exclusive = last_chunk
            .checked_add(1)
            .ok_or(StreamFsError::IntegrityFailed)?;
        if end_chunk_exclusive > total_chunks {
            return Err(StreamFsError::IntegrityFailed);
        }
        Ok(Self {
            manifest,
            total_chunks,
            range: Some(range),
            next_chunk_index: first_chunk,
            end_chunk_exclusive,
            expected_delivery_bytes: range.len(),
            delivered_bytes: 0,
        })
    }

    #[inline]
    pub fn next_chunk_index(&self) -> u64 {
        self.next_chunk_index
    }

    #[inline]
    pub fn end_chunk_exclusive(&self) -> u64 {
        self.end_chunk_exclusive
    }

    #[inline]
    pub fn delivered_bytes(&self) -> u64 {
        self.delivered_bytes
    }

    #[inline]
    pub fn expected_delivery_bytes(&self) -> u64 {
        self.expected_delivery_bytes
    }

    #[inline]
    pub fn is_complete(&self) -> bool {
        self.next_chunk_index == self.end_chunk_exclusive
            && self.delivered_bytes == self.expected_delivery_bytes
    }

    /// Verify a standalone `StreamChunkProof` against `manifest` without mutating state.
    pub fn verify_chunk_stateless(&self, proof: &StreamChunkProof) -> Result<(), StreamFsError> {
        if proof.siblings.len() > MAX_STREAM_MERKLE_SIBLINGS {
            return Err(StreamFsError::LimitExceeded("merkle proof too deep"));
        }
        let expected_len = self.manifest.expected_len_for_chunk(proof.chunk_index)?;
        if proof.chunk_data.len() != expected_len {
            return Err(StreamFsError::IntegrityFailed);
        }

        let mut cur = hash_stream_leaf(proof.chunk_index, &proof.chunk_data);
        let mut pos = proof.chunk_index;
        let mut level_len = self.total_chunks;
        let mut sib_iter = proof.siblings.iter();

        while level_len > 1 {
            if pos % 2 == 1 {
                let left = sib_iter.next().ok_or(StreamFsError::IntegrityFailed)?;
                cur = hash_stream_internal(left, &cur);
            } else if pos + 1 < level_len {
                let right = sib_iter.next().ok_or(StreamFsError::IntegrityFailed)?;
                cur = hash_stream_internal(&cur, right);
            }
            pos /= 2;
            level_len = level_len.div_ceil(2);
        }

        if sib_iter.next().is_some() {
            return Err(StreamFsError::IntegrityFailed);
        }
        if !rnet_asm::ct_eq_32(&cur, &self.manifest.tree_root) {
            return Err(StreamFsError::IntegrityFailed);
        }
        Ok(())
    }

    /// Verify the next expected chunk BEFORE delivering its requested byte slice.
    ///
    /// On ANY tamper, swap, wrong index, or truncation, mutates ZERO state and
    /// delivers ZERO unverified bytes.
    pub fn verify_next_chunk<'a>(
        &mut self,
        proof: &'a StreamChunkProof,
    ) -> Result<&'a [u8], StreamFsError> {
        if self.next_chunk_index >= self.end_chunk_exclusive
            || proof.chunk_index != self.next_chunk_index
        {
            return Err(StreamFsError::IntegrityFailed);
        }
        self.verify_chunk_stateless(proof)?;

        let Some(range) = self.range else {
            return Err(StreamFsError::IntegrityFailed);
        };
        let cs = u64::from(self.manifest.chunk_size);
        let chunk_offset = proof
            .chunk_index
            .checked_mul(cs)
            .ok_or(StreamFsError::IntegrityFailed)?;
        let chunk_len_u64 = proof.chunk_data.len() as u64;

        let slice_start_u64 = range.start.saturating_sub(chunk_offset);
        let range_end_rel = range
            .end
            .checked_sub(chunk_offset)
            .and_then(|d| d.checked_add(1))
            .ok_or(StreamFsError::IntegrityFailed)?;
        let slice_end_u64 = range_end_rel.min(chunk_len_u64);
        if slice_start_u64 > slice_end_u64 || slice_end_u64 > chunk_len_u64 {
            return Err(StreamFsError::IntegrityFailed);
        }

        let slice_start = usize::try_from(slice_start_u64).map_err(|_| StreamFsError::IntegrityFailed)?;
        let slice_end = usize::try_from(slice_end_u64).map_err(|_| StreamFsError::IntegrityFailed)?;
        let slice = proof
            .chunk_data
            .get(slice_start..slice_end)
            .ok_or(StreamFsError::IntegrityFailed)?;

        let next_delivered = self
            .delivered_bytes
            .checked_add(slice.len() as u64)
            .ok_or(StreamFsError::IntegrityFailed)?;
        if next_delivered > self.expected_delivery_bytes {
            return Err(StreamFsError::IntegrityFailed);
        }

        self.next_chunk_index += 1;
        self.delivered_bytes = next_delivered;
        Ok(slice)
    }

    /// Finalize the stream, rejecting tail truncation fail-closed.
    pub fn finish(self) -> Result<[u8; 32], StreamFsError> {
        if !self.is_complete() {
            return Err(StreamFsError::IntegrityFailed);
        }
        Ok(self.manifest.root_commitment)
    }
}

/// Hardened HTTP/1.1 streaming response head (`200`, `206`, `304`, `416`) written
/// BEFORE streaming BLAKE3 Merkle-verified chunks to the HTTP client socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamResponseHead {
    pub status: u16,
    pub content_type: String,
    pub content_length: u64,
    pub content_range: Option<String>,
    pub etag: Option<String>,
    pub content_disposition: Option<String>,
    pub accept_ranges: bool,
    pub verified_merkle: bool,
}

/// Serialize a hardened HTTP/1.1 streaming response head (zero `Server:` header,
/// `Connection: close`, strict header-injection guard).
pub fn write_stream_response_head(
    writer: &mut impl Write,
    head: &StreamResponseHead,
) -> io::Result<()> {
    let reason = match head.status {
        200 => "OK",
        206 => "Partial Content",
        304 => "Not Modified",
        416 => "Range Not Satisfiable",
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported stream response status",
            ));
        }
    };
    let check_val = |s: &str| -> io::Result<()> {
        if s.is_empty() || !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid stream response header value",
            ));
        }
        Ok(())
    };
    check_val(&head.content_type)?;
    if let Some(ref cr) = head.content_range {
        check_val(cr)?;
    }
    if let Some(ref et) = head.etag {
        check_val(et)?;
    }
    if let Some(ref cd) = head.content_disposition {
        check_val(cd)?;
    }

    let mut out = String::with_capacity(384);
    out.push_str("HTTP/1.1 ");
    out.push_str(&head.status.to_string());
    out.push(' ');
    out.push_str(reason);
    out.push_str("\r\nConnection: close\r\n");
    if head.status != 304 {
        out.push_str("Content-Type: ");
        out.push_str(&head.content_type);
        out.push_str("\r\nContent-Length: ");
        out.push_str(&head.content_length.to_string());
        out.push_str("\r\n");
    }
    if head.accept_ranges {
        out.push_str("Accept-Ranges: bytes\r\n");
    }
    if let Some(ref cr) = head.content_range {
        out.push_str("Content-Range: ");
        out.push_str(cr);
        out.push_str("\r\n");
    }
    if let Some(ref et) = head.etag {
        out.push_str("ETag: ");
        out.push_str(et);
        out.push_str("\r\n");
    }
    if let Some(ref cd) = head.content_disposition {
        out.push_str("Content-Disposition: ");
        out.push_str(cd);
        out.push_str("\r\n");
    }
    out.push_str("X-Content-Type-Options: nosniff\r\n");
    out.push_str("X-Frame-Options: DENY\r\n");
    out.push_str("Referrer-Policy: no-referrer\r\n");
    if head.verified_merkle {
        out.push_str("X-RedeemedNet-Verified: blake3-merkle\r\n");
    }
    out.push_str("\r\n");
    writer.write_all(out.as_bytes())?;
    writer.flush()
}

/// Zero-RAM metadata & BLAKE3 Merkle index for a single streamable file on disk.
#[derive(Clone, Debug)]
pub struct StreamFileAsset {
    url_path: String,
    fs_path: PathBuf,
    #[cfg(unix)]
    dev_ino: (u64, u64),
    mtime: Option<SystemTime>,
    content_type: &'static str,
    content_disposition: Option<String>,
    etag: String,
    manifest: StreamMerkleManifest,
    /// Precomputed Merkle tree levels (`levels[0]` = leaf hashes, `levels.last()` = `[tree_root]`).
    levels: Vec<Vec<[u8; 32]>>,
}

impl StreamFileAsset {
    #[inline]
    pub fn path(&self) -> &str {
        &self.url_path
    }

    #[inline]
    pub fn content_type(&self) -> &'static str {
        self.content_type
    }

    #[inline]
    pub fn content_disposition(&self) -> Option<&str> {
        self.content_disposition.as_deref()
    }

    #[inline]
    pub fn etag(&self) -> &str {
        &self.etag
    }

    #[inline]
    pub fn manifest(&self) -> StreamMerkleManifest {
        self.manifest
    }

    #[inline]
    pub fn root_hash(&self) -> [u8; 32] {
        self.manifest.root_commitment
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

    fn siblings_for_chunk(&self, chunk_index: u64) -> Result<Vec<[u8; 32]>, StreamFsError> {
        let count = self.chunk_count();
        if chunk_index >= count {
            return Err(StreamFsError::NotFound);
        }
        let mut pos = usize::try_from(chunk_index).map_err(|_| StreamFsError::NotFound)?;
        let mut siblings = Vec::with_capacity(self.levels.len());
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
        Ok(siblings)
    }
}

/// Zero-RAM catalog indexing a directory of arbitrarily large downloadable files
/// via streaming BLAKE3 Merkle chunk hashes.
#[derive(Clone, Debug)]
pub struct StreamFileCatalog {
    canonical_root: PathBuf,
    assets: BTreeMap<String, StreamFileAsset>,
    total_indexed_chunks: u64,
    skipped_symlinks: usize,
    skipped_hidden_or_invalid: usize,
}

impl StreamFileCatalog {
    /// Index a directory using hardened defaults (`256 KiB` chunks).
    pub fn load(root_dir: &Path) -> Result<Self, StreamFsError> {
        Self::load_with_config(root_dir, StreamCatalogConfig::default())
    }

    /// Index a directory under `config`, reading each file sequentially with a
    /// single reusable `chunk_size` buffer (ZERO full-file RAM retention).
    pub fn load_with_config(
        root_dir: &Path,
        config: StreamCatalogConfig,
    ) -> Result<Self, StreamFsError> {
        config.validate()?;
        let canonical_root =
            fs::canonicalize(root_dir).map_err(|e| StreamFsError::IoError(e.to_string()))?;
        let root_md =
            fs::metadata(&canonical_root).map_err(|e| StreamFsError::IoError(e.to_string()))?;
        if !root_md.is_dir() {
            return Err(StreamFsError::RootNotDirectory);
        }

        let mut catalog = Self {
            canonical_root: canonical_root.clone(),
            assets: BTreeMap::new(),
            total_indexed_chunks: 0,
            skipped_symlinks: 0,
            skipped_hidden_or_invalid: 0,
        };

        let mut scratch = vec![0u8; config.chunk_size as usize];
        let mut rel_segments = Vec::new();
        catalog.walk_dir(
            &canonical_root,
            &mut rel_segments,
            0,
            config,
            &mut scratch,
        )?;
        Ok(catalog)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.assets.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    #[inline]
    pub fn total_indexed_chunks(&self) -> u64 {
        self.total_indexed_chunks
    }

    #[inline]
    pub fn skipped_symlinks(&self) -> usize {
        self.skipped_symlinks
    }

    #[inline]
    pub fn skipped_hidden_or_invalid(&self) -> usize {
        self.skipped_hidden_or_invalid
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.assets.keys().map(String::as_str)
    }

    /// Strict fail-closed lookup for an untrusted HTTP request path.
    pub fn lookup(&self, raw_http_path: &str) -> Result<Option<&StreamFileAsset>, StreamFsError> {
        let canonical =
            normalize_http_path(raw_http_path).map_err(|_| StreamFsError::InvalidPath)?;
        Ok(self.assets.get(&canonical))
    }

    /// Exact lookup by canonical URL path (e.g. `"/latest.json"`).
    pub fn get_exact(&self, canonical_path: &str) -> Option<&StreamFileAsset> {
        self.assets.get(canonical_path)
    }

    /// Read a single chunk on demand from disk (`<= chunk_size` RAM), verifying:
    /// 1. Path containment inside `canonical_root` and `lstat` non-symlink,
    /// 2. `O_NOFOLLOW` open + Unix `(dev, ino)` pinning + `(len, mtime)` consistency,
    /// 3. Exact leaf digest match (`ct_eq_32`) against the startup Merkle tree!
    pub fn read_verified_chunk(
        &self,
        asset: &StreamFileAsset,
        chunk_index: u64,
    ) -> Result<StreamChunkProof, StreamFsError> {
        let expected_len = asset.manifest.expected_len_for_chunk(chunk_index)?;
        if !asset.fs_path.starts_with(&self.canonical_root) {
            return Err(StreamFsError::InvalidPath);
        }
        let lmd =
            fs::symlink_metadata(&asset.fs_path).map_err(|e| StreamFsError::IoError(e.to_string()))?;
        if lmd.file_type().is_symlink() {
            return Err(StreamFsError::FileChanged);
        }

        let mut file = open_regular_nofollow(&asset.fs_path)?;
        let md = file
            .metadata()
            .map_err(|e| StreamFsError::IoError(e.to_string()))?;
        if !md.is_file() || md.len() != asset.manifest.total_len {
            return Err(StreamFsError::FileChanged);
        }
        #[cfg(unix)]
        {
            if (md.dev(), md.ino()) != asset.dev_ino {
                return Err(StreamFsError::FileChanged);
            }
        }
        if let Some(expected_mtime) = asset.mtime {
            let cur_mtime = md.modified().ok();
            if cur_mtime != Some(expected_mtime) {
                return Err(StreamFsError::FileChanged);
            }
        }

        let offset = chunk_index
            .checked_mul(u64::from(asset.manifest.chunk_size))
            .ok_or(StreamFsError::IntegrityFailed)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| StreamFsError::IoError(e.to_string()))?;

        let mut buf = vec![0u8; expected_len];
        file.read_exact(&mut buf)
            .map_err(|_| StreamFsError::FileChanged)?;

        // Re-verify leaf hash against startup index before emitting proof!
        let leaf_idx = usize::try_from(chunk_index).map_err(|_| StreamFsError::NotFound)?;
        let expected_leaf = asset
            .levels
            .first()
            .and_then(|l| l.get(leaf_idx))
            .ok_or(StreamFsError::NotFound)?;
        let actual_leaf = hash_stream_leaf(chunk_index, &buf);
        if !rnet_asm::ct_eq_32(&actual_leaf, expected_leaf) {
            return Err(StreamFsError::FileChanged);
        }

        let siblings = asset.siblings_for_chunk(chunk_index)?;
        Ok(StreamChunkProof {
            chunk_index,
            chunk_data: buf,
            siblings,
        })
    }

    fn walk_dir(
        &mut self,
        current_dir: &Path,
        rel_segments: &mut Vec<String>,
        depth: usize,
        config: StreamCatalogConfig,
        scratch: &mut [u8],
    ) -> Result<(), StreamFsError> {
        if depth > config.max_dir_depth {
            return Err(StreamFsError::LimitExceeded("directory depth exceeded"));
        }

        let mut entries: Vec<(String, PathBuf, fs::FileType)> = Vec::new();
        let read_dir =
            fs::read_dir(current_dir).map_err(|e| StreamFsError::IoError(e.to_string()))?;
        for item in read_dir {
            let entry = item.map_err(|e| StreamFsError::IoError(e.to_string()))?;
            let ft = entry
                .file_type()
                .map_err(|e| StreamFsError::IoError(e.to_string()))?;
            if ft.is_symlink() {
                self.skipped_symlinks = self.skipped_symlinks.saturating_add(1);
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                self.skipped_hidden_or_invalid = self.skipped_hidden_or_invalid.saturating_add(1);
                continue;
            };
            if !is_safe_stream_segment(&name) {
                self.skipped_hidden_or_invalid = self.skipped_hidden_or_invalid.saturating_add(1);
                continue;
            }
            entries.push((name, entry.path(), ft));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path, ft) in entries {
            if ft.is_dir() {
                if depth >= config.max_dir_depth {
                    return Err(StreamFsError::LimitExceeded("directory depth exceeded"));
                }
                let canon_sub =
                    fs::canonicalize(&path).map_err(|e| StreamFsError::IoError(e.to_string()))?;
                if !canon_sub.starts_with(&self.canonical_root) {
                    return Err(StreamFsError::InvalidPath);
                }
                rel_segments.push(name);
                let res = self.walk_dir(&canon_sub, rel_segments, depth + 1, config, scratch);
                rel_segments.pop();
                res?;
            } else if ft.is_file() {
                if self.assets.len() >= config.max_files {
                    return Err(StreamFsError::LimitExceeded("max stream files exceeded"));
                }
                let canon_file =
                    fs::canonicalize(&path).map_err(|e| StreamFsError::IoError(e.to_string()))?;
                if !canon_file.starts_with(&self.canonical_root) {
                    return Err(StreamFsError::InvalidPath);
                }
                let lmd = fs::symlink_metadata(&path)
                    .map_err(|e| StreamFsError::IoError(e.to_string()))?;
                if lmd.file_type().is_symlink() {
                    self.skipped_symlinks = self.skipped_symlinks.saturating_add(1);
                    continue;
                }

                let mut file = open_regular_nofollow(&canon_file)?;
                let md = file
                    .metadata()
                    .map_err(|e| StreamFsError::IoError(e.to_string()))?;
                if !md.is_file() {
                    self.skipped_hidden_or_invalid =
                        self.skipped_hidden_or_invalid.saturating_add(1);
                    continue;
                }
                #[cfg(unix)]
                let dev_ino = {
                    if md.dev() != lmd.dev() || md.ino() != lmd.ino() {
                        return Err(StreamFsError::InvalidPath);
                    }
                    (md.dev(), md.ino())
                };
                let expected_len = md.len();
                if expected_len > config.max_file_bytes {
                    return Err(StreamFsError::LimitExceeded(
                        "file exceeds max_file_bytes",
                    ));
                }
                let expected_chunks = expected_len.div_ceil(u64::from(config.chunk_size));
                if expected_chunks > HARD_MAX_STREAM_CHUNKS {
                    return Err(StreamFsError::LimitExceeded(
                        "file chunk count exceeds hard cap",
                    ));
                }
                let next_total_chunks = self
                    .total_indexed_chunks
                    .checked_add(expected_chunks)
                    .ok_or(StreamFsError::LimitExceeded(
                        "aggregate catalog chunk count overflow",
                    ))?;
                if next_total_chunks > config.max_total_chunks {
                    return Err(StreamFsError::LimitExceeded(
                        "aggregate catalog chunk limit exceeded",
                    ));
                }
                let mtime = md.modified().ok();

                // Stream sequentially through the single reusable `scratch` buffer.
                let (manifest, levels) =
                    index_file_merkle(&mut file, expected_len, config.chunk_size, scratch)?;

                rel_segments.push(name.clone());
                let url_path = format!("/{}", rel_segments.join("/"));
                rel_segments.pop();
                if url_path.len() > MAX_HTTP_PATH_LEN {
                    return Err(StreamFsError::LimitExceeded("stream path exceeds max len"));
                }
                let canonical_url =
                    normalize_http_path(&url_path).map_err(|_| StreamFsError::InvalidPath)?;
                if self.assets.contains_key(&canonical_url) {
                    return Err(StreamFsError::InvalidPath);
                }

                let content_type = content_type_for_path(&canonical_url);
                let content_disposition = content_disposition_for_filename(&name);
                let etag = etag_for(&manifest.root_commitment);

                self.assets.insert(
                    canonical_url.clone(),
                    StreamFileAsset {
                        url_path: canonical_url,
                        fs_path: canon_file,
                        #[cfg(unix)]
                        dev_ino,
                        mtime,
                        content_type,
                        content_disposition,
                        etag,
                        manifest,
                        levels,
                    },
                );
                self.total_indexed_chunks = next_total_chunks;
            } else {
                self.skipped_hidden_or_invalid = self.skipped_hidden_or_invalid.saturating_add(1);
            }
        }
        Ok(())
    }
}

/// Stream a file sequentially using ONE reusable `scratch` buffer to build its
/// full BLAKE3 Merkle tree without loading the file into RAM.
fn index_file_merkle(
    file: &mut File,
    expected_len: u64,
    chunk_size: u32,
    scratch: &mut [u8],
) -> Result<(StreamMerkleManifest, Vec<Vec<[u8; 32]>>), StreamFsError> {
    if expected_len == 0 {
        // Confirm file truly has 0 readable bytes.
        let mut probe = [0u8; 1];
        if file
            .read(&mut probe)
            .map_err(|e| StreamFsError::IoError(e.to_string()))?
            != 0
        {
            return Err(StreamFsError::FileChanged);
        }
        let tree_root = hash_stream_empty();
        let root_commitment = hash_stream_root(0, chunk_size, &tree_root);
        return Ok((
            StreamMerkleManifest {
                root_commitment,
                tree_root,
                total_len: 0,
                chunk_size,
            },
            Vec::new(),
        ));
    }

    let cs = chunk_size as usize;
    let expected_chunks = expected_len.div_ceil(u64::from(chunk_size));
    let cap = usize::try_from(expected_chunks).map_err(|_| StreamFsError::LimitExceeded("too many chunks"))?;
    let mut leaves = Vec::with_capacity(cap);
    let mut total_read: u64 = 0;
    let mut chunk_idx: u64 = 0;

    loop {
        let filled = read_full_or_eof(file, &mut scratch[..cs])?;
        if filled == 0 {
            break;
        }
        total_read = total_read
            .checked_add(filled as u64)
            .ok_or(StreamFsError::FileChanged)?;
        if total_read > expected_len {
            return Err(StreamFsError::FileChanged);
        }
        leaves.push(hash_stream_leaf(chunk_idx, &scratch[..filled]));
        chunk_idx += 1;
        if filled < cs {
            // Confirm EOF right after short final chunk.
            let mut probe = [0u8; 1];
            if file
                .read(&mut probe)
                .map_err(|e| StreamFsError::IoError(e.to_string()))?
                != 0
            {
                return Err(StreamFsError::FileChanged);
            }
            break;
        }
    }

    if total_read != expected_len || leaves.len() as u64 != expected_chunks {
        return Err(StreamFsError::FileChanged);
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
                next.push(hash_stream_internal(&cur[i], &cur[i + 1]));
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
        .unwrap_or_else(hash_stream_empty);
    let root_commitment = hash_stream_root(expected_len, chunk_size, &tree_root);

    Ok((
        StreamMerkleManifest {
            root_commitment,
            tree_root,
            total_len: expected_len,
            chunk_size,
        },
        levels,
    ))
}

fn read_full_or_eof(file: &mut File, buf: &mut [u8]) -> Result<usize, StreamFsError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StreamFsError::IoError(e.to_string())),
        }
    }
    Ok(filled)
}

/// Emit `Content-Disposition: attachment; filename="..."` for downloadable
/// binary/installer extensions (inline for `.json`/`.txt`/metadata files).
fn content_disposition_for_filename(filename: &str) -> Option<String> {
    let ext = filename.rsplit_once('.').map(|(_, e)| e)?.to_ascii_lowercase();
    let is_attachment = matches!(
        ext.as_str(),
        "exe" | "msi" | "zip" | "tar" | "gz" | "xz" | "zst" | "7z" | "dmg" | "pkg" | "deb"
            | "rpm" | "appimage" | "bin" | "iso"
    );
    if !is_attachment {
        return None;
    }
    // Guard against any quote/semicolon/control byte in Content-Disposition filename.
    if filename
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        Some(format!("attachment; filename=\"{filename}\""))
    } else {
        Some("attachment".to_string())
    }
}

fn open_regular_nofollow(path: &Path) -> Result<File, StreamFsError> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW_LINUX_X86: i32 = 0x20000;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW_LINUX_X86)
            .open(path)
            .map_err(|e| StreamFsError::IoError(e.to_string()))
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86"))))]
    {
        File::open(path).map_err(|e| StreamFsError::IoError(e.to_string()))
    }
}

fn is_safe_stream_segment(seg: &str) -> bool {
    let b = seg.as_bytes();
    if b.is_empty()
        || b[0] == b'.'
        || seg.ends_with('.')
        || seg.eq_ignore_ascii_case("_headers")
        || seg.eq_ignore_ascii_case("_redirects")
    {
        return false;
    }
    b.iter()
        .all(|&c| (0x21..=0x7E).contains(&c) && !matches!(c, b'/' | b'\\' | b'?' | b'#' | b'%'))
}

fn parse_strict_u64(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn scratch_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "rnet_stream_fs_test_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rfc9110_single_range_and_multi_range_dos_rejection() {
        // Satisfiable single ranges on a 1000-byte file
        assert_eq!(
            parse_byte_range("bytes=0-99", 1000),
            RangeParseResult::Satisfiable(ByteRange { start: 0, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=900-5000", 1000),
            RangeParseResult::Satisfiable(ByteRange {
                start: 900,
                end: 999
            })
        );
        assert_eq!(
            parse_byte_range("bytes=950-", 1000),
            RangeParseResult::Satisfiable(ByteRange {
                start: 950,
                end: 999
            })
        );
        assert_eq!(
            parse_byte_range("bytes=-100", 1000),
            RangeParseResult::Satisfiable(ByteRange {
                start: 900,
                end: 999
            })
        );
        assert_eq!(
            parse_byte_range("bytes=-5000", 1000),
            RangeParseResult::Satisfiable(ByteRange { start: 0, end: 999 })
        );
        assert_eq!(
            ByteRange { start: 10, end: 29 }.content_range_header(1000),
            "bytes 10-29/1000"
        );
        assert_eq!(content_range_unsatisfiable(1000), "bytes */1000");

        // Unsatisfiable, malformed, inverted, empty-file, and multi-range DoS -> 416!
        for bad in [
            "bytes=1000-1001",
            "bytes=1000-",
            "bytes=200-100",
            "bytes=-0",
            "bytes=-",
            "bytes=+0-10",
            "bytes=0-0,1-1",
            "bytes=0-0,1-1,2-2,3-3,4-4,5-5",
            "items=0-10",
            "bytes=abc-def",
            "bytes=0--5",
            "bytes= 0-10",
            "",
        ] {
            assert_eq!(
                parse_byte_range(bad, 1000),
                RangeParseResult::Unsatisfiable,
                "expected 416 for {bad:?}"
            );
        }
        assert_eq!(parse_byte_range("bytes=0-0", 0), RangeParseResult::Unsatisfiable);
    }

    #[test]
    fn zero_ram_streaming_merkle_full_range_tamper_swap_and_truncation() {
        let dir = scratch_dir("stream");
        let outside = scratch_dir("stream_out");
        fs::write(outside.join("secret.bin"), b"SECRET").unwrap();

        // Create a 1.1 MiB installer (> 4 x 256 KiB chunks = 5 chunks) + latest.json + hidden files!
        let installer_len: usize = 262_144 * 4 + 100_003;
        let installer: Vec<u8> = (0..installer_len)
            .map(|i| ((i.wrapping_mul(131) + 17) & 0xFF) as u8)
            .collect();
        fs::write(dir.join("ExampleApp-Setup-1.0.exe"), &installer).unwrap();
        fs::write(dir.join("latest.json"), b"{\"version\":\"1.0\"}").unwrap();
        fs::write(dir.join("empty.bin"), b"").unwrap();
        fs::write(dir.join(".env"), b"HIDDEN").unwrap();
        fs::write(dir.join("_headers"), b"/*").unwrap();

        #[cfg(unix)]
        let sym_ok =
            std::os::unix::fs::symlink(outside.join("secret.bin"), dir.join("escape.exe")).is_ok();
        #[cfg(windows)]
        let sym_ok =
            std::os::windows::fs::symlink_file(outside.join("secret.bin"), dir.join("escape.exe"))
                .is_ok();

        let catalog = StreamFileCatalog::load(&dir).unwrap();
        assert_eq!(catalog.len(), 3);
        if sym_ok {
            assert_eq!(catalog.skipped_symlinks(), 1);
            assert!(catalog.lookup("/escape.exe").unwrap().is_none());
        }
        assert_eq!(catalog.lookup("/.env").unwrap_err(), StreamFsError::InvalidPath);
        assert_eq!(
            catalog.lookup("/_headers").unwrap_err(),
            StreamFsError::InvalidPath
        );

        let exe = catalog
            .lookup("/ExampleApp-Setup-1.0.exe")
            .unwrap()
            .unwrap();
        assert_eq!(exe.total_len(), installer_len as u64);
        assert_eq!(exe.chunk_count(), 5);
        assert_eq!(exe.content_type(), "application/octet-stream");
        assert_eq!(
            exe.content_disposition(),
            Some("attachment; filename=\"ExampleApp-Setup-1.0.exe\"")
        );

        let json = catalog.lookup("/latest.json").unwrap().unwrap();
        assert_eq!(json.content_type(), "application/json; charset=utf-8");
        assert_eq!(json.content_disposition(), None);

        // 1. Full streaming verification across all 5 x 256 KiB chunks + wire round-trip.
        let manifest_wire = exe.manifest().encode().unwrap();
        let manifest_dec = StreamMerkleManifest::decode(&manifest_wire).unwrap();
        let mut full_v = StreamChunkVerifier::new(exe.root_hash(), manifest_dec).unwrap();
        let mut full_out = Vec::with_capacity(installer_len);
        for idx in 0..exe.chunk_count() {
            let proof = catalog.read_verified_chunk(exe, idx).unwrap();
            let p_wire = proof.encode().unwrap();
            let p_dec = StreamChunkProof::decode(&p_wire, exe.chunk_size()).unwrap();
            full_out.extend_from_slice(full_v.verify_next_chunk(&p_dec).unwrap());
        }
        assert_eq!(full_v.finish().unwrap(), exe.root_hash());
        assert_eq!(full_out, installer);

        // 2. Partial Range streaming spanning chunks 1..=3 (middle of file!).
        let range = ByteRange {
            start: 300_000,
            end: 850_000,
        };
        let (first_c, last_c) = range.covering_chunks(exe.chunk_size());
        assert_eq!((first_c, last_c), (1, 3));
        let mut range_v =
            StreamChunkVerifier::new_for_range(exe.root_hash(), exe.manifest(), range).unwrap();
        let mut range_out = Vec::new();
        for idx in first_c..=last_c {
            let proof = catalog.read_verified_chunk(exe, idx).unwrap();
            range_out.extend_from_slice(range_v.verify_next_chunk(&proof).unwrap());
        }
        assert_eq!(range_v.finish().unwrap(), exe.root_hash());
        assert_eq!(range_out, &installer[300_000..=850_000]);

        // 3. 1-bit tamper on chunk 2 rejected BEFORE delivering any byte!
        let mut bad_v =
            StreamChunkVerifier::new_for_range(exe.root_hash(), exe.manifest(), range).unwrap();
        let p1 = catalog.read_verified_chunk(exe, 1).unwrap();
        let mut p2 = catalog.read_verified_chunk(exe, 2).unwrap();
        bad_v.verify_next_chunk(&p1).unwrap();
        let before = bad_v.delivered_bytes();
        p2.chunk_data[42] ^= 0x01;
        assert_eq!(
            bad_v.verify_next_chunk(&p2),
            Err(StreamFsError::IntegrityFailed)
        );
        assert_eq!(bad_v.delivered_bytes(), before);

        // 4. Chunk swap (chunk 2 delivered in slot 1) & tail truncation rejected!
        let mut swap_v =
            StreamChunkVerifier::new_for_range(exe.root_hash(), exe.manifest(), range).unwrap();
        let p2_clean = catalog.read_verified_chunk(exe, 2).unwrap();
        assert_eq!(
            swap_v.verify_next_chunk(&p2_clean),
            Err(StreamFsError::IntegrityFailed)
        );
        swap_v.verify_next_chunk(&p1).unwrap();
        assert_eq!(swap_v.finish(), Err(StreamFsError::IntegrityFailed));

        // 5. Leaf-as-internal domain separation proof.
        let l0 = hash_stream_leaf(0, b"aaaaaaaaaaaaaaaa");
        let l1 = hash_stream_leaf(1, b"bbbbbbbbbbbbbbbb");
        let mut joined = Vec::with_capacity(64);
        joined.extend_from_slice(&l0);
        joined.extend_from_slice(&l1);
        assert_ne!(hash_stream_leaf(0, &joined), hash_stream_internal(&l0, &l1));

        // 6. Empty 0-byte file verifies cleanly with 0 chunks.
        let empty = catalog.lookup("/empty.bin").unwrap().unwrap();
        let empty_v = StreamChunkVerifier::new(empty.root_hash(), empty.manifest()).unwrap();
        assert_eq!(empty_v.finish().unwrap(), empty.root_hash());

        // 7. StreamResponseHead serialization for 206 Partial Content + 416 Range Not Satisfiable.
        let mut head206 = Vec::new();
        write_stream_response_head(
            &mut head206,
            &StreamResponseHead {
                status: 206,
                content_type: exe.content_type().to_string(),
                content_length: range.len(),
                content_range: Some(range.content_range_header(exe.total_len())),
                etag: Some(exe.etag().to_string()),
                content_disposition: exe.content_disposition().map(str::to_string),
                accept_ranges: true,
                verified_merkle: true,
            },
        )
        .unwrap();
        let h206_s = String::from_utf8(head206).unwrap();
        assert!(h206_s.starts_with("HTTP/1.1 206 Partial Content\r\n"));
        assert!(h206_s.contains("Accept-Ranges: bytes\r\n"));
        assert!(h206_s.contains("Content-Range: bytes 300000-850000/"));
        assert!(h206_s.contains("Content-Disposition: attachment; filename=\"ExampleApp-Setup-1.0.exe\"\r\n"));
        assert!(h206_s.contains("X-RedeemedNet-Verified: blake3-merkle\r\n"));
        assert!(!h206_s.to_ascii_lowercase().contains("server:"));

        // 8. On-disk file mutation detected fail-closed on chunk read!
        let mut mutated = installer.clone();
        mutated[0] ^= 0xFF;
        fs::write(dir.join("ExampleApp-Setup-1.0.exe"), &mutated).unwrap();
        assert_eq!(
            catalog.read_verified_chunk(exe, 0),
            Err(StreamFsError::FileChanged)
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn enforces_aggregate_chunk_cap_and_manifest_chunk_ceiling() {
        let dir = scratch_dir("chunk_caps");
        // Two 128-byte files at 32B chunk_size = 4 chunks each = 8 chunks total.
        fs::write(dir.join("f1.bin"), vec![0x11u8; 128]).unwrap();
        fs::write(dir.join("f2.bin"), vec![0x22u8; 128]).unwrap();

        // Cap aggregate chunks to 6 -> fails closed before loading the 2nd file!
        assert!(matches!(
            StreamFileCatalog::load_with_config(
                &dir,
                StreamCatalogConfig {
                    chunk_size: 32,
                    max_file_bytes: 1024,
                    max_total_chunks: 6,
                    ..StreamCatalogConfig::default()
                }
            ),
            Err(StreamFsError::LimitExceeded(_))
        ));

        // With cap 8 -> loads cleanly and tracks total_indexed_chunks == 8.
        let ok_cat = StreamFileCatalog::load_with_config(
            &dir,
            StreamCatalogConfig {
                chunk_size: 32,
                max_file_bytes: 1024,
                max_total_chunks: 8,
                ..StreamCatalogConfig::default()
            },
        )
        .unwrap();
        assert_eq!(ok_cat.total_indexed_chunks(), 8);

        // Self-consistent manifest claiming > HARD_MAX_STREAM_CHUNKS rejected fail-closed!
        let huge_len = (HARD_MAX_STREAM_CHUNKS + 1) * 32;
        let fake_tree = [0xAAu8; 32];
        let fake_root = hash_stream_root(huge_len, 32, &fake_tree);
        let huge_manifest = StreamMerkleManifest {
            root_commitment: fake_root,
            tree_root: fake_tree,
            total_len: huge_len,
            chunk_size: 32,
        };
        assert_eq!(
            huge_manifest.verify(Some(&fake_root)),
            Err(StreamFsError::IntegrityFailed)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
