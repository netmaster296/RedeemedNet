//! RedeemedNet unified stack integration:
//! - Layer 5.5 (`rnet-name`) blinded DHT + SMT + witness-quorum resolution
//! - Layer 2 (`rnet-l2`) authenticated Quad-DH link fabric over `HolepunchUdpCarrier`
//! - Layer 3 (`rnet-l3`) SCION-style signed PCB + `wc_mac_m127` Hop Field routing
//! - Layer 4/5 (`newnet`) Wire v2 BBRv1 + `NEWNET-CERT1` session transport
//! - Layer 7 (`rnet-app`) capability tokens + incremental BLAKE3 Merkle streaming
//! - `RedeemedAegis` `AGT2` encrypted HTTP/tunnel bridge
#![forbid(unsafe_code)]

pub mod aegis_bridge;
pub mod holepunch;
pub mod http_ingress;
pub mod newnet_adapter;
pub mod pipeline;
pub mod proxy_http;
pub mod proxy_runtime;
pub mod site_fs;
pub mod site_runtime;
pub mod stream_fs;
pub mod stream_runtime;

pub use aegis_bridge::{
    AegisAppBridge, AegisBridgeError, AegisBridgeEvent, AegisBridgePolicy, AegisHttpRequest,
    AegisHttpResponse, AegisTunnelBridge, AuthorizedBridgePeer, AEGIS_TUNNEL_MAGIC,
};
pub use holepunch::{
    is_safe_test_port, HolepunchConfig, HolepunchError, HolepunchStats, HolepunchUdpCarrier,
    RendezvousResult, DEFAULT_MAX_PACKET_LEN, HARD_MAX_PACKET_LEN, SAFE_TEST_PORT_MAX,
    SAFE_TEST_PORT_MIN,
};
pub use http_ingress::{
    error_response, if_none_match_matches, parse_http_request_bytes, read_http_request,
    write_error_response, write_http_response, HttpIngressConfig, HttpIngressError, HttpMethod,
    HttpResponse, HttpVersion, ParsedHttpRequest, DEFAULT_REFERRER_POLICY, MAX_REQ_HEADERS,
    MAX_REQ_HEADER_BYTES, MAX_REQ_HEADER_NAME_BYTES, MAX_REQ_HEADER_VALUE_BYTES,
    MAX_REQ_LINE_BYTES,
};
pub use newnet_adapter::{
    CertifiedPeer, NewnetAdapterError, NewnetSessionAdapter, DEFAULT_MAX_SESSION_FRAME_LEN,
    HARD_MAX_SESSION_FRAME_LEN,
};
pub use pipeline::{
    build_cross_host_l2_l3_node, current_unix_secs, derive_ephemeral_channel_keys,
    derive_session_binding_hash, encode_app_request_frame, load_ephemeral_secret_file,
    mint_attenuated_object_capability, run_local_full_stack_e2e, scrub_and_remove_file,
    verify_merkle_stream, write_ephemeral_secret_file, AsmParityVector, EphemeralKeyGuard,
    FullStackReport, InterceptingCarrier, PeerBootstrapDescriptor, SovereignDirectory, StackError,
    ZeroizingBytes, MAX_BOOTSTRAP_DESCRIPTOR_BYTES,
};
pub use proxy_http::{
    forward_loopback_http, normalize_proxy_target, proxy_error_response, read_proxy_http_request,
    read_proxy_http_request_from_tcp, read_proxy_http_request_with_deadline,
    write_proxy_http_response, DeadlineReader as ProxyDeadlineReader, ProxyHttpError,
    ProxyIngressConfig, ProxyMethod, ProxyRequest, ProxyResponse, TcpDeadlineReader,
    TcpDeadlineWriter, DEFAULT_ALLOWED_REQ_HEADERS, DEFAULT_ALLOWED_RESP_HEADERS, DEFAULT_MAX_PROXY_REQ_BODY_BYTES,
    DEFAULT_MAX_PROXY_RESP_BODY_BYTES, DEFAULT_PROXY_TIMEOUT, HARD_MAX_PROXY_REQ_BODY_BYTES,
    HARD_MAX_PROXY_RESP_BODY_BYTES, MAX_CHUNKED_CHUNKS, MAX_PROXY_HEADERS,
    MAX_PROXY_HEADER_BYTES, MAX_PROXY_HEADER_NAME_BYTES, MAX_PROXY_HEADER_VALUE_BYTES,
    MAX_PROXY_LINE_BYTES, MAX_PROXY_TARGET_LEN,
};
pub use proxy_runtime::{
    default_proxy_body_caps, run_proxy_gateway_blocking, run_proxy_origin_blocking,
    spawn_proxy_gateway, spawn_proxy_origin, ProxyGatewayConfig, ProxyGatewayHandle,
    ProxyGatewayTelemetry, ProxyOriginConfig, ProxyOriginHandle, ProxyOriginTelemetry,
    DEFAULT_PROXY_FETCH_TIMEOUT, DEFAULT_PROXY_HTTP_IO_TIMEOUT, DEFAULT_PROXY_UPSTREAM_TIMEOUT,
    MAX_PROXY_ORIGIN_INFLIGHT_BYTES,
};
pub use rnet_core::magic::MAGIC_STACK;
pub use site_fs::{
    content_type_for_path, etag_for, normalize_http_path, SiteAsset, SiteCatalogConfig,
    SiteFsError, StaticSiteCatalog, DEFAULT_MAX_FILE_BYTES, DEFAULT_SITE_CHUNK_SIZE,
    HARD_MAX_FILE_BYTES, MAX_DIR_DEPTH, MAX_HTTP_PATH_LEN, MAX_SITE_FILES, MAX_TOTAL_SITE_BYTES,
};
pub use site_runtime::{
    default_gateway_max_asset_bytes, format_pin_summary, generate_site_identity_keypair,
    parse_jurisdiction, run_site_gateway_blocking, run_site_origin_blocking, spawn_site_gateway,
    spawn_site_origin, GatewayMerkleAssembler, GatewayTelemetry, OriginTelemetry,
    SiteGatewayConfig, SiteGatewayHandle, SiteOriginConfig, SiteOriginHandle, SitePeerPin,
    SiteSovereignRegistry, DEFAULT_FETCH_TIMEOUT, DEFAULT_HTTP_IO_TIMEOUT, DEFAULT_SITE_CSP,
    DEFAULT_SITE_PERMISSIONS_POLICY, DEFAULT_SITE_REFERRER_POLICY, MAX_GATEWAY_CONNS,
    MAX_GATEWAY_INFLIGHT_BYTES,
};
pub use stream_fs::{
    content_range_unsatisfiable, hash_stream_empty, hash_stream_internal, hash_stream_leaf,
    hash_stream_root, parse_byte_range, write_stream_response_head, ByteRange, RangeParseResult,
    StreamCatalogConfig, StreamChunkProof, StreamChunkVerifier, StreamFileAsset, StreamFileCatalog,
    StreamFsError, StreamMerkleManifest, StreamResponseHead, DEFAULT_MAX_STREAM_FILE_BYTES,
    DEFAULT_STREAM_CHUNK_SIZE, HARD_MAX_STREAM_CHUNKS, HARD_MAX_TOTAL_STREAM_CHUNKS,
    MAX_STREAM_CHUNK_SIZE, MAX_STREAM_DIR_DEPTH, MAX_STREAM_FILES, MAX_STREAM_MERKLE_SIBLINGS,
    MIN_STREAM_CHUNK_SIZE, STREAM_MANIFEST_LEN,
};
pub use stream_runtime::{
    run_stream_gateway_blocking, run_stream_origin_blocking, spawn_stream_gateway,
    spawn_stream_origin, StreamGatewayConfig, StreamGatewayHandle, StreamGatewayTelemetry,
    StreamOriginConfig, StreamOriginHandle, StreamOriginTelemetry, DEFAULT_STREAM_CHUNK_TIMEOUT,
    DEFAULT_STREAM_HTTP_IO_TIMEOUT, DEFAULT_STREAM_WRITE_TIMEOUT, MAX_STREAM_CONNS,
};
