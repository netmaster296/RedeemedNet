//! RedeemedNet Layer 7 content-addressed capability application protocol (`RNAP`).
//!
//! Replaces legacy HTTP/1.1, ambient cookies, and bearer tokens with:
//! - Unforgeable, monotonically attenuable Ed25519 + Macaroon HMAC-SHA256
//!   capability tokens bound to `(holder, audience, session_binding_hash, now_unix)`
//!   with constant-time verification and `Drop` zeroization (`SEC-APP-01`, `SEC-APP-02`).
//! - Domain-separated BLAKE3 content-addressed Merkle trees and incremental
//!   per-chunk verification before byte delivery (`SEC-APP-03`).
//! - Hardened binary multiplexed framing (`AppFrame`, `AppStreamMux`) with
//!   strict pre-allocation caps, control-byte smuggling rejection, and slow
//!   partial-stream reaping (`SEC-APP-04`).
//! - `CapabilityObjectServer` implementing `rnet_core::traits::AppService` and
//!   `AegisBridgeAdapter` for strict `RedeemedAegis` tunnel interop.

#![forbid(unsafe_code)]

pub mod aegis;
pub mod capability;
pub mod error;
pub mod frame;
pub mod merkle;
pub mod server;
pub mod validate;

pub use aegis::{
    AegisBridgeAdapter, AegisHttpRequest, AegisHttpResponse, HEADER_CALLER, HEADER_CAPABILITY,
    HEADER_MERKLE_ROOT,
};
pub use capability::{
    CapabilityAuthority, CapabilityContext, CapabilityRoot, CapabilityToken, CapabilityVerifier,
    Caveat, MethodMask, RootGrantSpec, VerifiedCapability, CAP_TOKEN_MAGIC, MAX_CAPABILITY_LEN,
    MAX_CAVEAT_DEPTH, MAX_NONCES_PER_HOLDER, MAX_NONCES_PER_TOKEN, MAX_REVOKED_TOKENS,
    MAX_TRACKED_NONCES,
};
pub use error::AppError;
pub use frame::{
    AppFrame, AppFramePayload, AppMsgType, AppRequestFrame, AppResponseFrame, AppStreamMux,
    MuxConfig, APP_FRAME_HEADER_LEN, DEFAULT_STREAM_IDLE_TIMEOUT_SECS, FLAG_END_STREAM,
    FLAG_HAS_MERKLE, HARD_MAX_CONCURRENT_STREAMS, HARD_MAX_STREAM_BUFFER_BYTES,
    HARD_MAX_TOTAL_MUX_BUFFER_BYTES, MAX_CONCURRENT_STREAMS, MAX_FRAME_LEN,
    MAX_STREAM_BUFFER_BYTES, MAX_TOTAL_MUX_BUFFER_BYTES,
};
pub use merkle::{
    hash_empty, hash_internal, hash_leaf, hash_root, IncrementalMerkleVerifier, MerkleChunkProof,
    MerkleManifest, MerkleObject, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, MAX_MERKLE_PROOF_SIBLINGS,
    MAX_OBJECT_LEN, MERKLE_MANIFEST_LEN, MIN_CHUNK_SIZE,
};
pub use rnet_core::magic::MAGIC_APP;
pub use server::{
    CapabilityObjectServer, ServerConfig, DEFAULT_MAX_OBJECTS, DEFAULT_MAX_OBJECT_BYTES,
    DEFAULT_MAX_PATHS, DEFAULT_MAX_SESSIONS, DEFAULT_MAX_TOTAL_STORAGE_BYTES,
};
pub use validate::{
    contains_control_bytes, is_path_within_prefix, validate_header_name, validate_header_value,
    validate_headers, validate_method, validate_resource_path, MAX_HEADERS, MAX_HEADER_BYTES,
    MAX_HEADER_NAME_LEN, MAX_HEADER_VALUE_LEN, MAX_METHOD_LEN, MAX_RESOURCE_LEN,
};
