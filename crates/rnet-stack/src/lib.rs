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
pub mod site_fs;
pub mod site_runtime;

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
