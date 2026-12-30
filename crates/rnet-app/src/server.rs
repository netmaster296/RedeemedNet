//! Capability-gated content-addressed object store and RPC server implementing
//! `rnet_core::traits::AppService` (`SEC-APP-01..04`, `SEC-ALL-03`).

use core::fmt;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use rnet_core::{AppRequest, AppResponse, AppService, NodeId, RnetIdentity};

use crate::capability::{
    CapabilityAuthority, CapabilityContext, CapabilityToken, MethodMask, VerifiedCapability,
};
use crate::error::AppError;
use crate::frame::{
    AppFrame, AppFramePayload, AppResponseFrame, FLAG_END_STREAM, FLAG_HAS_MERKLE,
};
use crate::merkle::{
    MerkleChunkProof, MerkleManifest, MerkleObject, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE,
    MIN_CHUNK_SIZE,
};
use crate::validate::{validate_method, validate_resource_path};

/// Default maximum stored distinct content-addressed objects in memory.
pub const DEFAULT_MAX_OBJECTS: usize = 1024;
/// Default maximum stored path bindings in `path_index` (`SEC-APP-04`).
pub const DEFAULT_MAX_PATHS: usize = 4096;
/// Default maximum single object or RPC payload size (4 MiB).
pub const DEFAULT_MAX_OBJECT_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum aggregate storage across all objects (32 MiB).
pub const DEFAULT_MAX_TOTAL_STORAGE_BYTES: usize = 32 * 1024 * 1024;
/// Default cap on tracked peer session bindings.
pub const DEFAULT_MAX_SESSIONS: usize = 1024;

type RpcHandler = Box<dyn Fn(&VerifiedCapability, &[u8]) -> Result<Vec<u8>, AppError> + Send>;

struct RegisteredRpc {
    required_method: MethodMask,
    handler: RpcHandler,
}

/// Hardened resource bounds for `CapabilityObjectServer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    pub chunk_size: u32,
    pub max_objects: usize,
    pub max_paths: usize,
    pub max_object_bytes: usize,
    pub max_total_storage_bytes: usize,
    pub max_sessions: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_objects: DEFAULT_MAX_OBJECTS,
            max_paths: DEFAULT_MAX_PATHS,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_total_storage_bytes: DEFAULT_MAX_TOTAL_STORAGE_BYTES,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

/// Capability-authenticated content-addressed object store and RPC server.
///
/// Routes:
/// - `PUT /objects/<path>`: store a BLAKE3 Merkle-committed object (`MethodMask::PUT`).
/// - `GET /objects/<path>`: fetch full object with authenticated `content_root_hash` (`MethodMask::GET`).
/// - `GET /objects/by-hash/<64-hex>`: fetch object by BLAKE3 root commitment (`MethodMask::GET`).
/// - `HEAD /objects/<path>`: fetch canonical encoded `MerkleManifest` (`MethodMask::HEAD`).
/// - `DELETE /objects/<path>`: delete path binding (`MethodMask::DELETE`).
/// - `RPC /rpc/echo`: built-in capability-gated echo RPC (`MethodMask::RPC`).
/// - `GET /rpc/health`: built-in capability-gated health check (`MethodMask::GET`).
/// - `ADMIN /rpc/admin/revoke`: revoke a 16-byte `token_id` (`MethodMask::ADMIN`).
/// - Custom RPC routes registered via `register_rpc`.
pub struct CapabilityObjectServer {
    authority: CapabilityAuthority,
    config: ServerConfig,
    /// Authenticated L4/L5 peer -> 32-byte channel binding hash.
    active_sessions: BTreeMap<NodeId, [u8; 32]>,
    /// Canonical object path -> BLAKE3 root commitment.
    path_index: BTreeMap<String, [u8; 32]>,
    /// Content-addressed Merkle objects keyed by `root_commitment`.
    objects: BTreeMap<[u8; 32], MerkleObject>,
    /// Reference counts per `root_commitment` across `path_index`.
    ref_counts: BTreeMap<[u8; 32], usize>,
    total_storage_bytes: usize,
    rpc_routes: BTreeMap<String, RegisteredRpc>,
    clock_override: Option<u64>,
}

impl fmt::Debug for CapabilityObjectServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityObjectServer")
            .field("node_id", &self.authority.node_id())
            .field("active_sessions", &self.active_sessions.len())
            .field("stored_objects", &self.objects.len())
            .field("total_storage_bytes", &self.total_storage_bytes)
            .finish()
    }
}

impl Drop for CapabilityObjectServer {
    fn drop(&mut self) {
        for binding in self.active_sessions.values_mut() {
            rnet_asm::secure_zero(binding);
        }
    }
}

impl CapabilityObjectServer {
    /// Construct a new server with a fresh `OsRng` capability authority and
    /// hardened default limits.
    pub fn new(identity: RnetIdentity) -> Self {
        Self::with_authority_and_config(CapabilityAuthority::new(identity), ServerConfig::default())
            .expect("default server config is valid")
    }

    /// Construct a server with explicit `CapabilityAuthority` and `ServerConfig`.
    pub fn with_authority_and_config(
        authority: CapabilityAuthority,
        config: ServerConfig,
    ) -> Result<Self, AppError> {
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&config.chunk_size) {
            return Err(AppError::InvalidParameter("chunk_size out of bounds"));
        }
        if config.max_objects == 0
            || config.max_paths == 0
            || config.max_object_bytes == 0
            || config.max_total_storage_bytes == 0
            || config.max_sessions == 0
        {
            return Err(AppError::InvalidParameter("server quotas must be >= 1"));
        }
        Ok(Self {
            authority,
            config,
            active_sessions: BTreeMap::new(),
            path_index: BTreeMap::new(),
            objects: BTreeMap::new(),
            ref_counts: BTreeMap::new(),
            total_storage_bytes: 0,
            rpc_routes: BTreeMap::new(),
            clock_override: None,
        })
    }

    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.authority.node_id()
    }

    #[inline]
    pub fn authority(&self) -> &CapabilityAuthority {
        &self.authority
    }

    #[inline]
    pub fn authority_mut(&mut self) -> &mut CapabilityAuthority {
        &mut self.authority
    }

    #[inline]
    pub fn stored_object_count(&self) -> usize {
        self.objects.len()
    }

    #[inline]
    pub fn stored_path_count(&self) -> usize {
        self.path_index.len()
    }

    #[inline]
    pub fn total_storage_bytes(&self) -> usize {
        self.total_storage_bytes
    }

    /// Override server wall-clock time (primarily for deterministic testing).
    pub fn set_now_unix(&mut self, now_unix: Option<u64>) {
        self.clock_override = now_unix;
    }

    /// Register or refresh an authenticated peer's 32-byte session channel binding.
    /// Rejects `NodeId::ZERO`, all-zero bindings, and table overflow fail-closed.
    pub fn bind_session(
        &mut self,
        peer: NodeId,
        session_binding_hash: [u8; 32],
    ) -> Result<(), AppError> {
        if peer == NodeId::ZERO || rnet_asm::ct_eq_32(&session_binding_hash, &[0u8; 32]) {
            return Err(AppError::InvalidParameter(
                "peer and session binding must be non-zero",
            ));
        }
        if !self.active_sessions.contains_key(&peer)
            && self.active_sessions.len() >= self.config.max_sessions
        {
            return Err(AppError::LimitExceeded);
        }
        if let Some(mut old) = self.active_sessions.insert(peer, session_binding_hash) {
            rnet_asm::secure_zero(&mut old);
        }
        Ok(())
    }

    /// Unbind and scrub a peer's session channel binding on disconnect.
    pub fn unbind_session(&mut self, peer: &NodeId) {
        if let Some(mut old) = self.active_sessions.remove(peer) {
            rnet_asm::secure_zero(&mut old);
        }
    }

    /// Register a custom capability-gated RPC route under `/rpc/...`.
    pub fn register_rpc<F>(
        &mut self,
        route: &str,
        required_method: MethodMask,
        handler: F,
    ) -> Result<(), AppError>
    where
        F: Fn(&VerifiedCapability, &[u8]) -> Result<Vec<u8>, AppError> + Send + 'static,
    {
        validate_resource_path(route)?;
        if !route.starts_with("/rpc/") || !required_method.is_valid() {
            return Err(AppError::InvalidParameter(
                "RPC route must start with /rpc/ and specify a valid method mask",
            ));
        }
        self.rpc_routes.insert(
            route.to_string(),
            RegisteredRpc {
                required_method,
                handler: Box::new(handler),
            },
        );
        Ok(())
    }

    /// Handle a request bound explicitly to `(session_binding_hash, now_unix)`.
    /// Always scrubs `req.capability_bytes` before returning.
    pub fn handle_request_in_session(
        &mut self,
        mut req: AppRequest,
        session_binding_hash: &[u8; 32],
        now_unix: u64,
    ) -> Result<AppResponse, AppError> {
        let res = self.dispatch_inner(&req, session_binding_hash, now_unix);
        rnet_asm::secure_zero(&mut req.capability_bytes);
        res
    }

    /// Stream an authorized content-addressed object as a verified manifest +
    /// ordered `MerkleChunkProof` sequence for incremental client verification.
    pub fn get_merkle_stream_in_session(
        &mut self,
        mut req: AppRequest,
        session_binding_hash: &[u8; 32],
        now_unix: u64,
    ) -> Result<(MerkleManifest, Vec<MerkleChunkProof>), AppError> {
        let res = (|| {
            validate_method(&req.method)?;
            validate_resource_path(&req.resource)?;
            if req.method != "GET" {
                return Err(AppError::MalformedFrame);
            }
            let _cap = self.authorize_request(
                req.caller,
                MethodMask::GET,
                &req.resource,
                &req.capability_bytes,
                session_binding_hash,
                now_unix,
            )?;
            let obj = self.lookup_object(&req.resource)?;
            Ok((obj.manifest(), obj.all_chunk_proofs()?))
        })();
        rnet_asm::secure_zero(&mut req.capability_bytes);
        res
    }

    /// Process a binary `AppFrame` (`Request`) on an authenticated session and
    /// return wire response frame(s), collapsing ALL capability failures into a
    /// uniform non-oracle `403 access denied` wire response (`SEC-ALL-03`).
    pub fn handle_wire_frame(
        &mut self,
        caller: NodeId,
        session_binding_hash: &[u8; 32],
        now_unix: u64,
        frame: AppFrame,
    ) -> Result<Vec<AppFrame>, AppError> {
        let stream_id = frame.stream_id;
        let AppFramePayload::Request(mut req_frame) = frame.payload else {
            return Err(AppError::MalformedFrame);
        };
        let app_req = AppRequest {
            caller,
            resource: req_frame.resource.clone(),
            method: req_frame.method.clone(),
            capability_bytes: core::mem::take(&mut req_frame.capability_bytes),
            body: core::mem::take(&mut req_frame.body),
        };
        req_frame.zeroize_secrets();

        match self.handle_request_in_session(app_req, session_binding_hash, now_unix) {
            Ok(resp) => {
                let manifest = resp
                    .content_root_hash
                    .and_then(|root| self.objects.get(&root).map(|o| o.manifest()));
                let flags = if manifest.is_some() {
                    FLAG_END_STREAM | FLAG_HAS_MERKLE
                } else {
                    FLAG_END_STREAM
                };
                Ok(vec![AppFrame {
                    flags,
                    stream_id,
                    payload: AppFramePayload::Response(AppResponseFrame {
                        status: resp.status,
                        headers: Vec::new(),
                        manifest,
                        body: resp.body,
                    }),
                }])
            }
            // Uniform non-oracle wire error responses (SEC-ALL-03).
            Err(AppError::CapabilityDenied) => Ok(vec![AppFrame {
                flags: FLAG_END_STREAM,
                stream_id,
                payload: AppFramePayload::Response(AppResponseFrame {
                    status: 403,
                    headers: Vec::new(),
                    manifest: None,
                    body: b"access denied".to_vec(),
                }),
            }]),
            Err(AppError::NotFound) => Ok(vec![AppFrame {
                flags: FLAG_END_STREAM,
                stream_id,
                payload: AppFramePayload::Response(AppResponseFrame {
                    status: 404,
                    headers: Vec::new(),
                    manifest: None,
                    body: b"not found".to_vec(),
                }),
            }]),
            Err(AppError::LimitExceeded) => Ok(vec![AppFrame {
                flags: FLAG_END_STREAM,
                stream_id,
                payload: AppFramePayload::Response(AppResponseFrame {
                    status: 413,
                    headers: Vec::new(),
                    manifest: None,
                    body: b"limit exceeded".to_vec(),
                }),
            }]),
            Err(e) => Err(e),
        }
    }

    fn current_unix(&self) -> u64 {
        if let Some(ts) = self.clock_override {
            return ts;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn authorize_request(
        &mut self,
        caller: NodeId,
        method: MethodMask,
        resource: &str,
        capability_bytes: &[u8],
        session_binding_hash: &[u8; 32],
        now_unix: u64,
    ) -> Result<VerifiedCapability, AppError> {
        // Collapse decode errors on untrusted capability blobs into uniform
        // non-oracle `CapabilityDenied` (preserving explicit LimitExceeded).
        let token = match CapabilityToken::decode(capability_bytes) {
            Ok(t) => t,
            Err(AppError::LimitExceeded) => return Err(AppError::LimitExceeded),
            Err(_) => return Err(AppError::CapabilityDenied),
        };
        let ctx = CapabilityContext {
            holder: caller,
            session_binding_hash: *session_binding_hash,
            method,
            resource,
            now_unix,
        };
        self.authority.verify(&token, &ctx)
    }

    fn dispatch_inner(
        &mut self,
        req: &AppRequest,
        session_binding_hash: &[u8; 32],
        now_unix: u64,
    ) -> Result<AppResponse, AppError> {
        validate_method(&req.method)?;
        validate_resource_path(&req.resource)?;
        let method_mask =
            MethodMask::from_method_name(&req.method).ok_or(AppError::MalformedFrame)?;

        let verified = self.authorize_request(
            req.caller,
            method_mask,
            &req.resource,
            &req.capability_bytes,
            session_binding_hash,
            now_unix,
        )?;

        if req.resource.starts_with("/objects/") {
            return self.handle_object_route(method_mask, &req.resource, &req.body);
        }
        if req.resource.starts_with("/rpc/") {
            return self.handle_rpc_route(&verified, method_mask, &req.resource, &req.body);
        }
        Err(AppError::NotFound)
    }

    fn handle_object_route(
        &mut self,
        method: MethodMask,
        resource: &str,
        body: &[u8],
    ) -> Result<AppResponse, AppError> {
        match method {
            MethodMask::PUT => {
                if resource == "/objects/"
                    || resource.ends_with('/')
                    || resource.starts_with("/objects/by-hash/")
                {
                    return Err(AppError::MalformedFrame);
                }
                if body.len() > self.config.max_object_bytes {
                    return Err(AppError::LimitExceeded);
                }
                let obj = MerkleObject::from_bytes(body.to_vec(), self.config.chunk_size)?;
                let root = obj.root_commitment();
                let manifest_bytes = obj.manifest().encode()?;

                // Account for path, reference, and storage caps BEFORE mutating state.
                let is_new_path = !self.path_index.contains_key(resource);
                if is_new_path && self.path_index.len() >= self.config.max_paths {
                    return Err(AppError::LimitExceeded);
                }
                let existing_same_root = self.path_index.get(resource).copied() == Some(root);
                let next_ref_count = if existing_same_root {
                    self.ref_counts.get(&root).copied().unwrap_or(1)
                } else {
                    self.ref_counts
                        .get(&root)
                        .copied()
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or(AppError::LimitExceeded)?
                };

                let already_present = self.objects.contains_key(&root);
                if !already_present {
                    if self.objects.len() >= self.config.max_objects {
                        return Err(AppError::LimitExceeded);
                    }
                    let new_total = self
                        .total_storage_bytes
                        .checked_add(body.len())
                        .ok_or(AppError::LimitExceeded)?;
                    if new_total > self.config.max_total_storage_bytes {
                        return Err(AppError::LimitExceeded);
                    }
                    self.objects.insert(root, obj);
                    self.total_storage_bytes = new_total;
                }

                // Release previous object reference if overwriting an existing path.
                if let Some(prev_root) = self.path_index.insert(resource.to_string(), root) {
                    if prev_root != root {
                        self.decrement_ref(prev_root);
                        self.ref_counts.insert(root, next_ref_count);
                    }
                } else {
                    self.ref_counts.insert(root, next_ref_count);
                }

                Ok(AppResponse {
                    status: 201,
                    content_root_hash: Some(root),
                    body: manifest_bytes,
                })
            }
            MethodMask::GET => {
                let obj = self.lookup_object(resource)?;
                Ok(AppResponse {
                    status: 200,
                    content_root_hash: Some(obj.root_commitment()),
                    body: obj.data().to_vec(),
                })
            }
            MethodMask::HEAD => {
                let obj = self.lookup_object(resource)?;
                Ok(AppResponse {
                    status: 200,
                    content_root_hash: Some(obj.root_commitment()),
                    body: obj.manifest().encode()?,
                })
            }
            MethodMask::DELETE => {
                let Some(old_root) = self.path_index.remove(resource) else {
                    return Err(AppError::NotFound);
                };
                self.decrement_ref(old_root);
                Ok(AppResponse {
                    status: 200,
                    content_root_hash: Some(old_root),
                    body: Vec::new(),
                })
            }
            _ => Err(AppError::CapabilityDenied),
        }
    }

    fn handle_rpc_route(
        &mut self,
        verified: &VerifiedCapability,
        method: MethodMask,
        resource: &str,
        body: &[u8],
    ) -> Result<AppResponse, AppError> {
        if body.len() > self.config.max_object_bytes {
            return Err(AppError::LimitExceeded);
        }
        if resource == "/rpc/echo" && method == MethodMask::RPC {
            let obj = MerkleObject::from_bytes(body.to_vec(), self.config.chunk_size)?;
            return Ok(AppResponse {
                status: 200,
                content_root_hash: Some(obj.root_commitment()),
                body: body.to_vec(),
            });
        }
        if resource == "/rpc/health" && matches!(method, MethodMask::GET | MethodMask::RPC) {
            let payload = b"ok".to_vec();
            let obj = MerkleObject::from_bytes(payload.clone(), self.config.chunk_size)?;
            return Ok(AppResponse {
                status: 200,
                content_root_hash: Some(obj.root_commitment()),
                body: payload,
            });
        }
        if resource == "/rpc/admin/revoke" && method == MethodMask::ADMIN {
            let id: [u8; 16] = body.try_into().map_err(|_| AppError::MalformedFrame)?;
            self.authority.revoke_token(id)?;
            return Ok(AppResponse {
                status: 200,
                content_root_hash: None,
                body: b"revoked".to_vec(),
            });
        }

        let Some(route) = self.rpc_routes.get(resource) else {
            return Err(AppError::NotFound);
        };
        if !method.is_subset_of(route.required_method) {
            return Err(AppError::CapabilityDenied);
        }
        let out = (route.handler)(verified, body)?;
        if out.len() > self.config.max_object_bytes {
            return Err(AppError::LimitExceeded);
        }
        let obj = MerkleObject::from_bytes(out.clone(), self.config.chunk_size)?;
        Ok(AppResponse {
            status: 200,
            content_root_hash: Some(obj.root_commitment()),
            body: out,
        })
    }

    fn lookup_object(&self, resource: &str) -> Result<&MerkleObject, AppError> {
        if let Some(hex_root) = resource.strip_prefix("/objects/by-hash/") {
            if hex_root.len() != 64
                || !hex_root
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(AppError::MalformedFrame);
            }
            let raw = hex::decode(hex_root).map_err(|_| AppError::MalformedFrame)?;
            let key: [u8; 32] = raw.as_slice().try_into().map_err(|_| AppError::MalformedFrame)?;
            return self.objects.get(&key).ok_or(AppError::NotFound);
        }
        let root = self.path_index.get(resource).ok_or(AppError::NotFound)?;
        self.objects.get(root).ok_or(AppError::NotFound)
    }

    fn decrement_ref(&mut self, root: [u8; 32]) {
        let should_remove = match self.ref_counts.get_mut(&root) {
            Some(c) if *c > 1 => {
                *c -= 1;
                false
            }
            _ => true,
        };
        if should_remove {
            self.ref_counts.remove(&root);
            if let Some(removed) = self.objects.remove(&root) {
                self.total_storage_bytes = self
                    .total_storage_bytes
                    .saturating_sub(removed.data().len());
            }
        }
    }
}

impl AppService for CapabilityObjectServer {
    type Error = AppError;

    /// Fail-closed `AppService` entry point: requires an active bound session
    /// for `req.caller`, verifies the capability token against that session,
    /// and scrubs `req.capability_bytes` before returning.
    fn handle_request(&mut self, mut req: AppRequest) -> Result<AppResponse, Self::Error> {
        let Some(&binding) = self.active_sessions.get(&req.caller) else {
            rnet_asm::secure_zero(&mut req.capability_bytes);
            return Err(AppError::CapabilityDenied);
        };
        let now_unix = self.current_unix();
        self.handle_request_in_session(req, &binding, now_unix)
    }
}
