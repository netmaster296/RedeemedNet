//! Live 2-machine RedeemedNet end-to-end proof runner (e.g. Windows
//! `192.0.2.10` <-> Linux `198.51.100.20`).
//!
//! Exercises ALL 7 layers (`rnet-name -> rnet-l2 -> rnet-l3 -> newnet -> rnet-app ->
//! RedeemedAegis`) live across real LAN UDP sockets on safe free ports `19000..=19100`
//! using simultaneous UDP hole-punching (ZERO firewall edits!), ephemeral `OsRng` keys
//! persisted with `0600`/`icacls` and scrubbed+deleted on exit, and real inline wire
//! untrusted-peer rejection, 1-bit tamper rejection, captured-packet replay rejection,
//! and Win64 MSVC <-> Linux x86_64 GNU ASM bit-identical parity verification.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use rnet_app::{
    AppFrame, AppFramePayload, CapabilityObjectServer, IncrementalMerkleVerifier,
    MerkleChunkProof, MerkleManifest,
};
use rnet_core::crypto::SecretBytes;
use rnet_core::identity::RnetIdentity;
use rnet_core::traits::{
    AppRequest, LinkLayer, PathNetworkLayer, PathPolicy, SessionTransport,
};
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag};
use rnet_core::wire::{WireReader, WireWriter};
use rnet_l2::{L2Config, L2Node};
use rnet_l3::{AsAuthority, AsTrustStore, L3Packet, PacketType};
use rnet_stack::{
    build_cross_host_l2_l3_node, current_unix_secs, derive_ephemeral_channel_keys,
    derive_session_binding_hash, encode_app_request_frame, is_safe_test_port,
    load_ephemeral_secret_file, mint_attenuated_object_capability, scrub_and_remove_file,
    write_ephemeral_secret_file, AegisAppBridge, AegisBridgeEvent, AegisBridgePolicy,
    AegisTunnelBridge, AsmParityVector, AuthorizedBridgePeer, EphemeralKeyGuard, HolepunchConfig,
    HolepunchUdpCarrier, InterceptingCarrier, NewnetSessionAdapter, PeerBootstrapDescriptor,
    SovereignDirectory, ZeroizingBytes,
};

const STAGE_TIMEOUT: Duration = Duration::from_secs(15);
const STREAM_CAP: u64 = 1;
const STREAM_APP: u64 = 2;
const STREAM_MERKLE: u64 = 3;

struct Args {
    role: String,
    bind_ip: IpAddr,
    peer_ip: IpAddr,
    port_base: u16,
    secret_file: PathBuf,
    pub_out: PathBuf,
    peer_pub: PathBuf,
    ephem_key_file: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    let mut role = None;
    let mut bind_ip = None;
    let mut peer_ip = None;
    let mut port_base = Some(19_010u16);
    let mut secret_file = None;
    let mut pub_out = None;
    let mut peer_pub = None;
    let mut ephem_key_file = None;

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--role" => role = Some(val),
            "--bind-ip" => {
                bind_ip = Some(val.parse::<IpAddr>().map_err(|e| format!("bad --bind-ip: {e}"))?)
            }
            "--peer-ip" => {
                peer_ip = Some(val.parse::<IpAddr>().map_err(|e| format!("bad --peer-ip: {e}"))?)
            }
            "--port-base" => {
                port_base = Some(
                    val.parse::<u16>()
                        .map_err(|e| format!("bad --port-base: {e}"))?,
                )
            }
            "--secret-file" => secret_file = Some(PathBuf::from(val)),
            "--pub-out" => pub_out = Some(PathBuf::from(val)),
            "--peer-pub" => peer_pub = Some(PathBuf::from(val)),
            "--ephem-key" => ephem_key_file = Some(PathBuf::from(val)),
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    let role = role.ok_or("missing --role (server|client|gen-secret)")?;
    if role == "gen-secret" {
        let sf = secret_file.ok_or("gen-secret requires --secret-file")?;
        return Ok(Args {
            role,
            bind_ip: "127.0.0.1".parse().unwrap(),
            peer_ip: "127.0.0.1".parse().unwrap(),
            port_base: 19_010,
            secret_file: sf,
            pub_out: PathBuf::new(),
            peer_pub: PathBuf::new(),
            ephem_key_file: PathBuf::new(),
        });
    }

    let pb = port_base.unwrap();
    for offset in [0u16, 1, 10, 20] {
        let p = pb.saturating_add(offset);
        if !is_safe_test_port(p) {
            return Err(format!(
                "port {p} outside designated safe testbed range 19000..=19100"
            ));
        }
    }

    Ok(Args {
        role,
        bind_ip: bind_ip.ok_or("missing --bind-ip")?,
        peer_ip: peer_ip.ok_or("missing --peer-ip")?,
        port_base: pb,
        secret_file: secret_file.ok_or("missing --secret-file")?,
        pub_out: pub_out.ok_or("missing --pub-out")?,
        peer_pub: peer_pub.ok_or("missing --peer-pub")?,
        ephem_key_file: ephem_key_file.ok_or("missing --ephem-key")?,
    })
}

fn wait_for_peer_descriptor(path: &PathBuf, timeout: Duration) -> Result<PeerBootstrapDescriptor, String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(desc) = PeerBootstrapDescriptor::read_from_file(path) {
            return Ok(desc);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "timed out waiting for peer public descriptor at {}",
        path.display()
    ))
}

/// Open a simultaneous UDP pinhole on `(local_addr <-> peer_addr)` using
/// `HolepunchUdpCarrier::hole_punch_rendezvous`, then drop the carrier so
/// `NewnetSessionAdapter` can immediately bind the exact same 4-tuple pinhole.
fn punch_udp_pinhole(
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    punch_secret: SecretBytes<32>,
) -> Result<(), String> {
    let carrier = HolepunchUdpCarrier::bind(
        HolepunchConfig::new(local_addr, vec![peer_addr]).with_punch_secret(punch_secret),
    )
    .map_err(|e| format!("pinhole bind {local_addr}: {e}"))?;
    let res = carrier
        .hole_punch_rendezvous(peer_addr, STAGE_TIMEOUT, Duration::from_millis(20))
        .map_err(|e| format!("pinhole rendezvous {local_addr} <-> {peer_addr}: {e}"))?;
    println!(
        "[PINHOLE] {local_addr} <-> {peer_addr} OPEN (probes={}, rtt={}ms)",
        res.probes_sent,
        res.elapsed.as_millis()
    );
    drop(carrier);
    Ok(())
}

fn encode_merkle_bundle(
    manifest: &MerkleManifest,
    proofs: &[MerkleChunkProof],
) -> Result<Vec<u8>, String> {
    let mut w = WireWriter::with_max_len(256 * 1024);
    manifest
        .write_to(&mut w)
        .map_err(|e| format!("manifest encode: {e}"))?;
    w.write_u16(proofs.len() as u16)
        .map_err(|e| format!("proof count: {e}"))?;
    for p in proofs {
        p.write_to(&mut w).map_err(|e| format!("proof encode: {e}"))?;
    }
    Ok(w.into_vec())
}

fn decode_merkle_bundle(bytes: &[u8]) -> Result<(MerkleManifest, Vec<MerkleChunkProof>), String> {
    let mut r = WireReader::new(bytes);
    let manifest = MerkleManifest::read_from(&mut r).map_err(|e| format!("manifest decode: {e}"))?;
    let cnt = r.read_u16().map_err(|e| format!("proof count: {e}"))? as usize;
    if cnt > 64 {
        return Err("too many Merkle chunk proofs".into());
    }
    let mut proofs = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        proofs.push(MerkleChunkProof::read_from(&mut r).map_err(|e| format!("proof decode: {e}"))?);
    }
    r.finish().map_err(|e| format!("trailing bundle bytes: {e}"))?;
    Ok((manifest, proofs))
}

fn make_live_asset_payload() -> Vec<u8> {
    // 18 KiB = 5 BLAKE3 Merkle chunks at DEFAULT_CHUNK_SIZE (4096B)
    (0..18_432usize)
        .map(|i| ((i.wrapping_mul(41).wrapping_add(17)) & 0xFF) as u8)
        .collect()
}

/// Originate a signed L3 `PathBeacon` backdated by 10 seconds (`now - 10`) to
/// tolerate real-world NTP clock skew between physical hosts (matching DNSSEC /
/// `rnet-name` / `rnet-app` inception margins), while keeping ALL verification
/// strictly pinned to live wall-clock `SystemTime::now()`.
fn send_beacon_with_skew_margin<L: LinkLayer>(
    node: &mut rnet_l3::CrossHostAsNode<L>,
    iface: InterfaceId,
    lifetime_secs: u64,
) -> Result<(), String> {
    let skewed_origin = current_unix_secs().saturating_sub(10);
    node.set_clock(Some(skewed_origin));
    let res = node
        .send_beacon(iface, lifetime_secs)
        .map(|_| ())
        .map_err(|e| format!("send_beacon: {e}"));
    node.set_clock(None);
    res
}

fn run_server(args: &Args) -> Result<(), String> {
    let now = current_unix_secs();
    let session_secret =
        load_ephemeral_secret_file(&args.secret_file).map_err(|e| format!("secret file: {e}"))?;

    // RAII ephemeral OsRng keyfile (`0600` on Linux, scrubbed & deleted on Drop!)
    let key_guard = EphemeralKeyGuard::create(args.ephem_key_file.clone(), "rnet-linux-server")
        .map_err(|e| format!("ephem key: {e}"))?;
    let id_srv = key_guard.identity().clone();
    let as_srv = AsAuthority::generate(AsId(64_513), JurisdictionTag::CH, Vec::new())
        .map_err(|e| format!("as gen: {e}"))?;

    let l2_addr = SocketAddr::new(args.bind_ip, args.port_base);
    let untrusted_addr = SocketAddr::new(args.bind_ip, args.port_base + 1);
    let newnet_addr = SocketAddr::new(args.bind_ip, args.port_base + 10);
    let agt2_addr = SocketAddr::new(args.bind_ip, args.port_base + 20);

    let peer_l2_addr = SocketAddr::new(args.peer_ip, args.port_base);
    let peer_untrusted_addr = SocketAddr::new(args.peer_ip, args.port_base + 1);
    let peer_newnet_addr = SocketAddr::new(args.peer_ip, args.port_base + 10);
    let peer_agt2_addr = SocketAddr::new(args.peer_ip, args.port_base + 20);

    let srv_cert = id_srv.make_newnet_cert(now + 3600);
    let my_desc = PeerBootstrapDescriptor {
        ed25519_pub: id_srv.ed25519_pub(),
        x25519_pub: id_srv.x25519_pub(),
        newnet_cert: srv_cert,
        as_id: AsId(64_513),
        jurisdiction: JurisdictionTag::CH,
        as_ed25519_pub: as_srv.identity().ed25519_pub(),
        l2_addr,
        newnet_addr,
        agt2_addr,
    };
    std::fs::write(&args.pub_out, my_desc.encode_text())
        .map_err(|e| format!("write pub_out: {e}"))?;
    println!(
        "[SERVER] Ready node={} backend={} (pub -> {})",
        id_srv.node_id(),
        rnet_asm::active_backend(),
        args.pub_out.display()
    );

    let peer_desc = wait_for_peer_descriptor(&args.peer_pub, Duration::from_secs(20))?;
    let peer_node = peer_desc.node_id();
    println!("[SERVER] Loaded peer public descriptor node={peer_node}");

    let mut trust = AsTrustStore::new();
    trust
        .register(as_srv.trust_anchor())
        .map_err(|e| format!("trust self: {e}"))?;
    trust
        .register(peer_desc.as_trust_anchor())
        .map_err(|e| format!("trust peer: {e}"))?;

    let policy = PathPolicy {
        allowed_jurisdictions: vec![JurisdictionTag::US, JurisdictionTag::CH],
        denied_jurisdictions: vec![JurisdictionTag(999)],
        max_hops: 8,
    };

    // === STAGE 2: Live L2 + L3 over HolepunchUdpCarrier (port_base) ===
    let (punch_l2, _) = derive_ephemeral_channel_keys(&session_secret).map_err(|e| e.to_string())?;
    let mut l3_srv = build_cross_host_l2_l3_node(
        l2_addr,
        peer_l2_addr,
        punch_l2,
        id_srv.clone(),
        peer_node,
        as_srv,
        peer_desc.as_id,
        trust,
        policy.clone(),
        now + 3600,
        true,
    )
    .map_err(|e| format!("build l2/l3: {e}"))?;

    let rz = l3_srv
        .link()
        .underlay()
        .inner()
        .hole_punch_rendezvous(peer_l2_addr, STAGE_TIMEOUT, Duration::from_millis(20))
        .map_err(|e| format!("L2 holepunch: {e}"))?;
    println!(
        "[SERVER][L2] Hole-punch OPEN {l2_addr} <-> {peer_l2_addr} (probes={}, {}ms)",
        rz.probes_sent,
        rz.elapsed.as_millis()
    );

    // Wait for L2 mutual Quad-DH handshake + L3 PathBeacon exchange
    let deadline = Instant::now() + STAGE_TIMEOUT;
    let mut last_beacon_tx: Option<Instant> = None;
    let mut link_announced = false;
    let mut parity_checked = false;
    let local_parity = AsmParityVector::compute_active();
    assert_eq!(
        local_parity,
        AsmParityVector::compute_scalar_ref(),
        "Linux ASM vs scalar parity"
    );

    let mut got_replay_probe = false;
    let mut saw_tamper_and_replay = false;
    let mut saw_l3_tamper = false;
    let mut l3_rx_count = 0u64;

    while Instant::now() < deadline {
        if !l3_srv.link().has_neighbor(&peer_node) {
            let _ = l3_srv.link_mut().poll_underlay(32);
            thread::sleep(Duration::from_millis(2));
            continue;
        }
        if !link_announced {
            println!("[SERVER][L2] Authenticated Quad-DH link UP with {peer_node}");
            link_announced = true;
        }
        if l3_srv.selector().paths_for_dest(peer_desc.as_id) == 0
            && last_beacon_tx.map_or(true, |t| t.elapsed() >= Duration::from_millis(400))
        {
            send_beacon_with_skew_margin(&mut l3_srv, InterfaceId(1), 3600)?;
            last_beacon_tx = Some(Instant::now());
        }

        if let Some(pkt) = l3_srv.recv_packet().map_err(|e| format!("l3 recv: {e}"))? {
            l3_rx_count += 1;
            if pkt.payload.starts_with(b"RNP1") {
                let win_parity = AsmParityVector::decode(&pkt.payload).map_err(|e| e.to_string())?;
                if win_parity != local_parity {
                    return Err(format!(
                        "ASM PARITY MISMATCH: win={win_parity:?} != linux={local_parity:?}"
                    ));
                }
                parity_checked = true;
                println!(
                    "[SERVER][L3+ASM] BIT-IDENTICAL Win64<->Linux ASM parity VERIFIED over signed L3 (crc32c={:#010x}, cpl={}, bucket={}, lpm={:?})",
                    win_parity.crc32c_val,
                    win_parity.cpl_32,
                    win_parity.kad_bucket,
                    (win_parity.lpm_best_idx, win_parity.lpm_best_len)
                );
                // Reply with Linux's own signed L3 packet carrying Linux's parity vector
                let deadline_path = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline_path
                    && l3_srv.selector().paths_for_dest(peer_desc.as_id) == 0
                {
                    let _ = l3_srv.poll_once();
                    thread::sleep(Duration::from_millis(2));
                }
                let wire = local_parity.encode().map_err(|e| e.to_string())?;
                l3_srv
                    .send_packet(peer_desc.as_id, peer_node, &policy, &wire)
                    .map_err(|e| format!("l3 reply parity: {e}"))?;
            } else if pkt.payload == b"LIVE-REPLAY-PROBE" {
                got_replay_probe = true;
                println!("[SERVER][L3] Accepted LIVE-REPLAY-PROBE (first copy)");
            } else if pkt.payload == b"LIVE-STAGE2-DONE" {
                let l2_stats = l3_srv.link().stats().clone();
                let l3_stats = l3_srv.router().stats().clone();
                saw_tamper_and_replay = l2_stats.dropped_aead_auth >= 1 && l2_stats.dropped_replay >= 1;
                saw_l3_tamper = l3_stats.dropped >= 1;
                println!(
                    "[SERVER][L2+L3-MITM] Wire proofs: l2_aead_dropped={}, l2_replay_dropped={}, l3_router_dropped={}, l3_delivered={}",
                    l2_stats.dropped_aead_auth,
                    l2_stats.dropped_replay,
                    l3_stats.dropped,
                    l3_rx_count
                );
                if !saw_tamper_and_replay || !saw_l3_tamper {
                    return Err(format!(
                        "MITM wire proofs incomplete: aead={} replay={} l3_drop={}",
                        l2_stats.dropped_aead_auth, l2_stats.dropped_replay, l3_stats.dropped
                    ));
                }
                // Acknowledge completion cleanly
                l3_srv
                    .send_packet(peer_desc.as_id, peer_node, &policy, b"STAGE2-ACK")
                    .map_err(|e| format!("send STAGE2-ACK: {e}"))?;
                break;
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    if !parity_checked || !got_replay_probe || !saw_tamper_and_replay || !saw_l3_tamper {
        return Err("Stage 2/3 L2+L3 live proofs did not complete in time".into());
    }

    // === STAGE 3d: Live Untrusted-Peer Rejection Across LAN (port_base + 1) ===
    {
        let (punch_u, _) =
            derive_ephemeral_channel_keys(&session_secret).map_err(|e| e.to_string())?;
        let u_carrier = HolepunchUdpCarrier::bind(
            HolepunchConfig::new(untrusted_addr, vec![peer_untrusted_addr])
                .with_punch_secret(punch_u),
        )
        .map_err(|e| format!("untrusted bind: {e}"))?;
        u_carrier
            .hole_punch_rendezvous(peer_untrusted_addr, STAGE_TIMEOUT, Duration::from_millis(20))
            .map_err(|e| format!("untrusted pinhole: {e}"))?;
        let mut cfg = L2Config::default();
        let mut allowed = BTreeSet::new();
        allowed.insert(peer_node); // ONLY certified Windows peer allowed — rogue fails closed!
        cfg.allowed_peers = Some(allowed);
        let mut gate = L2Node::new(id_srv.clone(), u_carrier, cfg)
            .map_err(|e| format!("untrusted gate: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let _ = gate.poll_underlay(32);
            if gate.stats().dropped_untrusted_peer >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if gate.neighbor_count() != 0 || gate.stats().dropped_untrusted_peer == 0 {
            return Err(format!(
                "Untrusted peer gate failed: neighbors={} dropped_untrusted={}",
                gate.neighbor_count(),
                gate.stats().dropped_untrusted_peer
            ));
        }
        println!(
            "[SERVER][SEC-STACK-02] Live untrusted rogue peer REJECTED across LAN (neighbors=0, dropped_untrusted_peer={})",
            gate.stats().dropped_untrusted_peer
        );
    }

    // === STAGE 4: Live newnet BBRv1 + rnet-app Capability PUT/GET + Merkle (port_base + 10) ===
    {
        let (punch_nn, _) =
            derive_ephemeral_channel_keys(&session_secret).map_err(|e| e.to_string())?;
        punch_udp_pinhole(newnet_addr, peer_newnet_addr, punch_nn)?;

        let mut nn_srv = NewnetSessionAdapter::bind(id_srv.clone(), newnet_addr)
            .map_err(|e| format!("newnet bind: {e}"))?;
        let win_node = nn_srv
            .register_certified_peer(
                peer_desc.ed25519_pub,
                &peer_desc.newnet_cert,
                peer_newnet_addr,
                now,
            )
            .map_err(|e| format!("newnet register peer: {e}"))?;

        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline {
            let _ = nn_srv.poll();
            if nn_srv.is_peer_connected(win_node) {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        if !nn_srv.is_peer_connected(win_node) {
            return Err("newnet live handshake timed out on server".into());
        }
        println!(
            "[SERVER][L4/L5] Live newnet Wire v2 BBRv1 + NEWNET-CERT1 session OPEN with {win_node}"
        );

        let session_binding = derive_session_binding_hash(
            &peer_desc.ed25519_pub,
            &peer_desc.x25519_pub,
            &id_srv.ed25519_pub(),
            &id_srv.x25519_pub(),
            session_secret.as_bytes(),
        )
        .map_err(|e| e.to_string())?;

        let mut app_srv = CapabilityObjectServer::new(id_srv.clone());
        app_srv
            .bind_session(win_node, session_binding)
            .map_err(|e| format!("bind session: {e}"))?;

        // Mint attenuated PUT|GET capability (wrapped in RAII ZeroizingBytes for error-path scrub)
        let cap_bytes = ZeroizingBytes::new(
            mint_attenuated_object_capability(
                &app_srv,
                win_node,
                session_binding,
                "/objects/live",
                now,
                600,
            )
            .map_err(|e| e.to_string())?,
        );
        nn_srv
            .send_session_data(win_node, STREAM_CAP, cap_bytes.as_slice())
            .map_err(|e| format!("send cap: {e}"))?;

        // Serve PUT, escalation DELETE (expect 403), and Merkle GET over newnet
        let mut served_put = false;
        let mut served_escalate = false;
        let mut served_get = false;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline && !(served_put && served_escalate && served_get) {
            if let Some(dg) = nn_srv
                .recv_session_data()
                .map_err(|e| format!("newnet recv: {e}"))?
            {
                if dg.stream_id == STREAM_APP {
                    let frame = AppFrame::decode(&dg.payload)
                        .map_err(|e| format!("app decode: {e}"))?;
                    let is_put = matches!(
                        &frame.payload,
                        AppFramePayload::Request(r) if r.method == "PUT"
                    );
                    let is_del = matches!(
                        &frame.payload,
                        AppFramePayload::Request(r) if r.method == "DELETE"
                    );
                    let is_get = matches!(
                        &frame.payload,
                        AppFramePayload::Request(r) if r.method == "GET"
                    );
                    if is_get {
                        let AppFramePayload::Request(req_f) = frame.payload else {
                            unreachable!();
                        };
                        let (manifest, proofs) = app_srv
                            .get_merkle_stream_in_session(
                                AppRequest {
                                    caller: dg.peer_node,
                                    resource: req_f.resource.clone(),
                                    method: req_f.method.clone(),
                                    capability_bytes: req_f.capability_bytes.clone(),
                                    body: Vec::new(),
                                },
                                &session_binding,
                                now,
                            )
                            .map_err(|e| format!("get merkle stream: {e}"))?;
                        let bundle = encode_merkle_bundle(&manifest, &proofs)?;
                        nn_srv
                            .send_session_data(win_node, STREAM_MERKLE, &bundle)
                            .map_err(|e| format!("send merkle bundle: {e}"))?;
                        served_get = true;
                        println!(
                            "[SERVER][L7] Streamed {} BLAKE3 Merkle chunks (root={})",
                            proofs.len(),
                            hex::encode(manifest.root_commitment)
                        );
                    } else {
                        let resps = app_srv
                            .handle_wire_frame(dg.peer_node, &session_binding, now, frame)
                            .map_err(|e| format!("handle_wire_frame: {e}"))?;
                        let encoded = resps[0].encode().map_err(|e| format!("encode resp: {e}"))?;
                        nn_srv
                            .send_session_data(win_node, STREAM_APP, &encoded)
                            .map_err(|e| format!("send app resp: {e}"))?;
                        if is_put {
                            served_put = true;
                            println!("[SERVER][L7] Authorized capability PUT stored in BLAKE3 object store");
                        } else if is_del {
                            served_escalate = true;
                            println!("[SERVER][L7] Rejected attenuated DELETE escalation with uniform 403");
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        // Flush final Merkle response bytes across BBRv1
        for _ in 0..80 {
            let _ = nn_srv.poll();
            if nn_srv.pending_tx_bytes() == 0 {
                thread::sleep(Duration::from_millis(5));
            } else {
                thread::sleep(Duration::from_millis(2));
            }
        }
        if !(served_put && served_escalate && served_get) {
            return Err("Stage 4 newnet+rnet-app did not complete on server".into());
        }

        // === STAGE 5: Live RedeemedAegis AGT2 Encrypted Bridge + Tamper/Replay (port_base + 20) ===
        let (punch_agt, agt_psk) =
            derive_ephemeral_channel_keys(&session_secret).map_err(|e| e.to_string())?;
        let agt_carrier = HolepunchUdpCarrier::bind(
            HolepunchConfig::new(agt2_addr, vec![peer_agt2_addr]).with_punch_secret(punch_agt),
        )
        .map_err(|e| format!("agt2 bind: {e}"))?;
        agt_carrier
            .hole_punch_rendezvous(peer_agt2_addr, STAGE_TIMEOUT, Duration::from_millis(20))
            .map_err(|e| format!("agt2 pinhole: {e}"))?;

        let mut bridge = AegisTunnelBridge::new(id_srv.clone(), agt_psk, agt_carrier);
        bridge.allow_peer(AuthorizedBridgePeer {
            label: "win-live-origin".into(),
            node_id: peer_node,
            x25519_pub: peer_desc.x25519_pub,
        });

        let bridge_policy = AegisBridgePolicy::default();
        let mut bridged_ok = false;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline {
            bridge.poll_once().map_err(|e| format!("agt2 poll: {e}"))?;
            while let Some(ev) = bridge.pop_event() {
                match ev {
                    AegisBridgeEvent::SessionEstablished { sid, peer_node: pn, .. } => {
                        println!("[SERVER][AEGIS-AGT2] Live Noise_IK + PQ-PSK session sid={sid} OPEN with {pn}");
                    }
                    AegisBridgeEvent::Request {
                        sid,
                        peer_node: pn,
                        request,
                    } => {
                        if request.target == "/objects/live/done" {
                            if bridge.auth_rejections() < 2 {
                                return Err(format!(
                                    "Expected >= 2 AGT2 tamper/replay rejections, got {}",
                                    bridge.auth_rejections()
                                ));
                            }
                            let ack = AegisAppBridge::generic_error_response(request.req_id, 200);
                            bridge
                                .send_response(sid, &ack)
                                .map_err(|e| format!("agt2 ack: {e}"))?;
                            println!(
                                "[SERVER][AEGIS-AGT2] Live wire tamper & replay REJECTED (auth_rejections={})",
                                bridge.auth_rejections()
                            );
                            bridged_ok = true;
                        } else {
                            let mut resp = AegisAppBridge::dispatch_service(
                                &mut app_srv,
                                pn,
                                &request,
                                &bridge_policy,
                            );
                            AegisAppBridge::sanitize_egress_response(&mut resp, &bridge_policy);
                            bridge
                                .send_response(sid, &resp)
                                .map_err(|e| format!("agt2 send resp: {e}"))?;
                            println!(
                                "[SERVER][AEGIS-AGT2] Bridged {} {} -> status={} ({}B)",
                                request.method,
                                request.target,
                                resp.status,
                                resp.body.len()
                            );
                        }
                    }
                    AegisBridgeEvent::Response { .. } => {}
                }
            }
            if bridged_ok {
                thread::sleep(Duration::from_millis(50));
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        if !bridged_ok {
            return Err("Stage 5 AGT2 bridge timed out on server".into());
        }
    }

    println!("[SERVER] ALL 7 LAYERS + LIVE SECURITY PROOFS PASSED — cleaning up ephemeral keys");
    Ok(())
}

fn run_client(args: &Args) -> Result<(), String> {
    let now = current_unix_secs();
    let session_secret =
        load_ephemeral_secret_file(&args.secret_file).map_err(|e| format!("secret file: {e}"))?;

    let key_guard = EphemeralKeyGuard::create(args.ephem_key_file.clone(), "rnet-win-client")
        .map_err(|e| format!("ephem key: {e}"))?;
    let id_cli = key_guard.identity().clone();
    let as_cli = AsAuthority::generate(AsId(64_512), JurisdictionTag::US, Vec::new())
        .map_err(|e| format!("as gen: {e}"))?;

    let l2_addr = SocketAddr::new(args.bind_ip, args.port_base);
    let untrusted_addr = SocketAddr::new(args.bind_ip, args.port_base + 1);
    let newnet_addr = SocketAddr::new(args.bind_ip, args.port_base + 10);
    let agt2_addr = SocketAddr::new(args.bind_ip, args.port_base + 20);

    let peer_l2_addr = SocketAddr::new(args.peer_ip, args.port_base);
    let peer_untrusted_addr = SocketAddr::new(args.peer_ip, args.port_base + 1);
    let peer_newnet_addr = SocketAddr::new(args.peer_ip, args.port_base + 10);
    let peer_agt2_addr = SocketAddr::new(args.peer_ip, args.port_base + 20);

    let cli_cert = id_cli.make_newnet_cert(now + 3600);
    let my_desc = PeerBootstrapDescriptor {
        ed25519_pub: id_cli.ed25519_pub(),
        x25519_pub: id_cli.x25519_pub(),
        newnet_cert: cli_cert,
        as_id: AsId(64_512),
        jurisdiction: JurisdictionTag::US,
        as_ed25519_pub: as_cli.identity().ed25519_pub(),
        l2_addr,
        newnet_addr,
        agt2_addr,
    };
    std::fs::write(&args.pub_out, my_desc.encode_text())
        .map_err(|e| format!("write pub_out: {e}"))?;
    println!(
        "[CLIENT] Ready node={} backend={} (pub -> {})",
        id_cli.node_id(),
        rnet_asm::active_backend(),
        args.pub_out.display()
    );

    let peer_desc = wait_for_peer_descriptor(&args.peer_pub, Duration::from_secs(20))?;

    // === STAGE 1: Layer 5.5 Sovereign Naming (`rnet-name`, ZERO ICANN/WebPKI) ===
    let mut dir = SovereignDirectory::build_with_edge_record(
        peer_desc.ed25519_pub,
        peer_desc.x25519_pub,
        peer_desc.as_id,
        peer_desc.l2_addr.to_string(),
        now,
    )
    .map_err(|e| format!("rnet-name build: {e}"))?;
    let resolved = dir
        .resolve_name("edge.sovereign.rnet", now)
        .map_err(|e| format!("rnet-name resolve: {e}"))?;
    dir.assert_blinded_privacy(&[
        b"edge",
        b"sovereign",
        peer_desc.node_id().as_bytes().as_slice(),
        &peer_desc.ed25519_pub,
    ])
    .map_err(|e| format!("blinded privacy: {e}"))?;
    println!(
        "[CLIENT][L5.5] Resolved edge.sovereign.rnet -> node={} as={} locator={:?} (ZERO plaintext on DHT/wire)",
        resolved.target_node, resolved.target_as, resolved.locator_hint
    );

    let mut trust = AsTrustStore::new();
    trust
        .register(as_cli.trust_anchor())
        .map_err(|e| format!("trust self: {e}"))?;
    trust
        .register(peer_desc.as_trust_anchor())
        .map_err(|e| format!("trust peer: {e}"))?;

    let policy = PathPolicy {
        allowed_jurisdictions: vec![JurisdictionTag::US, JurisdictionTag::CH],
        denied_jurisdictions: vec![JurisdictionTag(999)],
        max_hops: 8,
    };

    // === STAGE 2: Live L2 + L3 + Cross-Host ASM Parity ===
    let (punch_l2, _) = derive_ephemeral_channel_keys(&session_secret).map_err(|e| e.to_string())?;
    let mut l3_cli = build_cross_host_l2_l3_node(
        l2_addr,
        peer_l2_addr,
        punch_l2,
        id_cli.clone(),
        resolved.target_node,
        as_cli,
        resolved.target_as,
        trust,
        policy.clone(),
        now + 3600,
        true,
    )
    .map_err(|e| format!("build l2/l3: {e}"))?;

    let rz = l3_cli
        .link()
        .underlay()
        .inner()
        .hole_punch_rendezvous(peer_l2_addr, STAGE_TIMEOUT, Duration::from_millis(20))
        .map_err(|e| format!("L2 holepunch: {e}"))?;
    println!(
        "[CLIENT][L2] Hole-punch OPEN {l2_addr} <-> {peer_l2_addr} (probes={}, {}ms)",
        rz.probes_sent,
        rz.elapsed.as_millis()
    );

    l3_cli
        .link_mut()
        .initiate_link(
            InterfaceId(1),
            resolved.locator_hint.clone().unwrap(),
            Some(resolved.target_node),
            1,
        )
        .map_err(|e| format!("initiate_link: {e}"))?;

    let deadline = Instant::now() + STAGE_TIMEOUT;
    while Instant::now() < deadline {
        let _ = l3_cli.link_mut().poll_underlay(32);
        if l3_cli.link().has_neighbor(&resolved.target_node) {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    if !l3_cli.link().has_neighbor(&resolved.target_node) {
        return Err("L2 live handshake timed out on client".into());
    }
    println!(
        "[CLIENT][L2] Authenticated Quad-DH link UP with {}",
        resolved.target_node
    );

    // Exchange L3 signed PathBeacons (with 10s real-world NTP skew margin)
    let mut last_beacon_tx: Option<Instant> = None;
    let deadline = Instant::now() + STAGE_TIMEOUT;
    while Instant::now() < deadline {
        if last_beacon_tx.map_or(true, |t| t.elapsed() >= Duration::from_millis(400)) {
            send_beacon_with_skew_margin(&mut l3_cli, InterfaceId(1), 3600)?;
            last_beacon_tx = Some(Instant::now());
        }
        let _ = l3_cli.poll_once();
        if l3_cli.selector().paths_for_dest(resolved.target_as) > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    if l3_cli.selector().paths_for_dest(resolved.target_as) == 0 {
        return Err("L3 PathBeacon exchange timed out on client".into());
    }
    println!("[CLIENT][L3] Chained Ed25519 PathBeacon verified & admitted into PathSelector");

    // Send Win64 ASM parity vector inside signed L3 packet & verify Linux reply
    let local_parity = AsmParityVector::compute_active();
    assert_eq!(local_parity, AsmParityVector::compute_scalar_ref());
    let parity_wire = local_parity.encode().map_err(|e| e.to_string())?;
    l3_cli
        .send_packet(
            resolved.target_as,
            resolved.target_node,
            &policy,
            &parity_wire,
        )
        .map_err(|e| format!("send parity: {e}"))?;

    let mut linux_parity = None;
    let deadline = Instant::now() + STAGE_TIMEOUT;
    while Instant::now() < deadline && linux_parity.is_none() {
        if let Some(pkt) = l3_cli.recv_packet().map_err(|e| format!("l3 recv: {e}"))? {
            linux_parity = Some(AsmParityVector::decode(&pkt.payload).map_err(|e| e.to_string())?);
        }
        thread::sleep(Duration::from_millis(2));
    }
    let linux_parity = linux_parity.ok_or("timed out awaiting Linux ASM parity reply")?;
    if linux_parity != local_parity {
        return Err(format!(
            "ASM parity mismatch: win={local_parity:?} != linux={linux_parity:?}"
        ));
    }
    println!(
        "[CLIENT][L3+ASM] BIT-IDENTICAL Win64<->Linux ASM parity CONFIRMED (wc_mac={}, crc32c={:#010x})",
        hex::encode(linux_parity.wc_mac_tag),
        linux_parity.crc32c_val
    );

    // === STAGE 3: Live Wire MITM Tamper & Replay Rejection across LAN ===
    // (3a) Live 1-bit wire flip at L2 AEAD
    l3_cli.link().underlay().arm_flip_next_tx(30, 0x01);
    l3_cli
        .send_packet(
            resolved.target_as,
            resolved.target_node,
            &policy,
            b"L2-TAMPER-TEST",
        )
        .map_err(|e| format!("send l2 tamper: {e}"))?;
    thread::sleep(Duration::from_millis(30));

    // (3b) Live captured L2 wire packet replay
    l3_cli.link().underlay().arm_capture_next_tx();
    l3_cli
        .send_packet(
            resolved.target_as,
            resolved.target_node,
            &policy,
            b"LIVE-REPLAY-PROBE",
        )
        .map_err(|e| format!("send replay probe: {e}"))?;
    let (dst_loc, captured) = l3_cli
        .link()
        .underlay()
        .pop_captured()
        .ok_or("failed capturing raw L2 packet for live replay")?;
    thread::sleep(Duration::from_millis(30));
    l3_cli
        .link()
        .underlay()
        .inject_raw(&dst_loc, &captured)
        .map_err(|e| format!("inject live replay: {e}"))?;
    thread::sleep(Duration::from_millis(30));

    // (3c) Live L3 Hop Field MAC 1-bit tamper sent inside a VALID encrypted L2 frame!
    let chosen = l3_cli
        .selector()
        .select_path(resolved.target_as, &policy, now)
        .map_err(|e| format!("select_path: {e}"))?
        .clone();
    let host_cert = l3_cli
        .authority()
        .issue_host_cert(id_cli.node_id(), now + 3600)
        .map_err(|e| format!("host_cert: {e}"))?;
    let mut bad_hops = chosen.verified.hops.clone();
    if let Some(last_hf) = bad_hops.last_mut() {
        last_hf.mac[0] ^= 0x80; // Corrupt Linux AS's wc_mac_m127 Hop Field MAC!
    }
    let bad_l3 = L3Packet::build_signed(
        PacketType::Data,
        &id_cli,
        AsId(64_512),
        resolved.target_as,
        resolved.target_node,
        chosen.verified.path_nonce,
        chosen.verified.path_timestamp,
        bad_hops,
        Some(host_cert),
        999,
        b"L3-HF-TAMPER".to_vec(),
    )
    .map_err(|e| format!("build bad l3: {e}"))?;
    let mut bad_l3_wire = bad_l3.encode().map_err(|e| format!("encode bad l3: {e}"))?;
    // Advance curr_hf to 1 as if forwarded onto the wire toward Linux AS
    bad_l3_wire[7] = 1;
    l3_cli
        .link_mut()
        .send_frame(InterfaceId(1), resolved.target_node, &bad_l3_wire)
        .map_err(|e| format!("send tampered l3: {e}"))?;
    thread::sleep(Duration::from_millis(40));

    // Signal Stage 2/3 completion and await server's MITM proof confirmation
    l3_cli
        .send_packet(
            resolved.target_as,
            resolved.target_node,
            &policy,
            b"LIVE-STAGE2-DONE",
        )
        .map_err(|e| format!("send STAGE2-DONE: {e}"))?;
    let mut acked = false;
    let deadline = Instant::now() + STAGE_TIMEOUT;
    while Instant::now() < deadline && !acked {
        if let Some(pkt) = l3_cli.recv_packet().map_err(|e| format!("l3 ack recv: {e}"))? {
            if pkt.payload == b"STAGE2-ACK" {
                acked = true;
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    if !acked {
        return Err("server did not confirm Stage 2/3 MITM rejection".into());
    }
    println!("[CLIENT][L2+L3-MITM] Live LAN tamper & replay rejection confirmed by Linux server");

    // === STAGE 3d: Live Untrusted Rogue Identity Probe (port_base + 1) ===
    {
        let (punch_u, _) =
            derive_ephemeral_channel_keys(&session_secret).map_err(|e| e.to_string())?;
        let rogue_carrier = HolepunchUdpCarrier::bind(
            HolepunchConfig::new(untrusted_addr, vec![peer_untrusted_addr])
                .with_punch_secret(punch_u),
        )
        .map_err(|e| format!("rogue bind: {e}"))?;
        rogue_carrier
            .hole_punch_rendezvous(peer_untrusted_addr, STAGE_TIMEOUT, Duration::from_millis(20))
            .map_err(|e| format!("rogue pinhole: {e}"))?;
        let rogue_id = RnetIdentity::generate();
        let mut rogue_l2 = L2Node::new(rogue_id, rogue_carrier, L2Config::default())
            .map_err(|e| format!("rogue l2: {e}"))?;
        rogue_l2
            .initiate_link(
                InterfaceId(1),
                peer_untrusted_addr.to_string(),
                Some(resolved.target_node),
                1,
            )
            .map_err(|e| format!("rogue init: {e}"))?;
        for _ in 0..80 {
            let _ = rogue_l2.poll_underlay(16);
            thread::sleep(Duration::from_millis(5));
        }
        if rogue_l2.has_neighbor(&resolved.target_node) {
            return Err("SECURITY FAILURE: untrusted rogue peer established L2 link!".into());
        }
        println!("[CLIENT][SEC-STACK-02] Untrusted rogue identity rejected fail-closed across LAN");
    }

    // === STAGE 4: Live newnet BBRv1 + rnet-app Capability PUT/GET + Merkle (port_base + 10) ===
    let saved_cap: ZeroizingBytes;
    let expected_root: [u8; 32];
    let asset_payload = make_live_asset_payload();
    {
        let (punch_nn, _) =
            derive_ephemeral_channel_keys(&session_secret).map_err(|e| e.to_string())?;
        punch_udp_pinhole(newnet_addr, peer_newnet_addr, punch_nn)?;

        let mut nn_cli = NewnetSessionAdapter::bind(id_cli.clone(), newnet_addr)
            .map_err(|e| format!("newnet bind: {e}"))?;
        let srv_node = nn_cli
            .register_certified_peer(
                resolved.ed25519_pub,
                &peer_desc.newnet_cert,
                peer_newnet_addr,
                now,
            )
            .map_err(|e| format!("newnet register: {e}"))?;
        nn_cli
            .connect_peer(srv_node)
            .map_err(|e| format!("newnet connect: {e}"))?;

        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline {
            let _ = nn_cli.poll();
            if nn_cli.is_peer_connected(srv_node) {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        if !nn_cli.is_peer_connected(srv_node) {
            return Err("newnet live handshake timed out on client".into());
        }
        println!(
            "[CLIENT][L4/L5] Live newnet Wire v2 BBRv1 + NEWNET-CERT1 session OPEN with {srv_node}"
        );

        // Receive attenuated capability minted by Linux server over stream 1
        let mut cap_opt = None;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline && cap_opt.is_none() {
            if let Some(dg) = nn_cli
                .recv_session_data()
                .map_err(|e| format!("recv cap: {e}"))?
            {
                if dg.stream_id == STREAM_CAP {
                    cap_opt = Some(dg.payload);
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        saved_cap = ZeroizingBytes::new(
            cap_opt.ok_or("timed out awaiting attenuated capability from server")?,
        );

        // 4a. PUT 18 KiB multi-chunk asset over newnet BBRv1
        let put_wire = encode_app_request_frame(
            10,
            "PUT",
            "/objects/live/sovereign-asset.bin",
            saved_cap.to_vec_copy(),
            asset_payload.clone(),
        )
        .map_err(|e| e.to_string())?;
        nn_cli
            .send_session_data(srv_node, STREAM_APP, &put_wire)
            .map_err(|e| format!("send PUT: {e}"))?;

        let mut put_manifest = None;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline && put_manifest.is_none() {
            if let Some(dg) = nn_cli
                .recv_session_data()
                .map_err(|e| format!("recv PUT resp: {e}"))?
            {
                if dg.stream_id == STREAM_APP {
                    let frame = AppFrame::decode(&dg.payload).map_err(|e| e.to_string())?;
                    if let AppFramePayload::Response(r) = frame.payload {
                        if r.status != 200 && r.status != 201 {
                            return Err(format!("PUT failed with status {}", r.status));
                        }
                        put_manifest = r.manifest;
                    }
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        let put_manifest = put_manifest.ok_or("missing PUT MerkleManifest from Linux server")?;
        expected_root = put_manifest.root_commitment;
        println!(
            "[CLIENT][L7] PUT 18 KiB asset succeeded (BLAKE3 root={})",
            hex::encode(expected_root)
        );

        // 4b. Prove attenuated DELETE escalation is rejected live with 403
        let del_wire = encode_app_request_frame(
            11,
            "DELETE",
            "/objects/live/sovereign-asset.bin",
            saved_cap.to_vec_copy(),
            Vec::new(),
        )
        .map_err(|e| e.to_string())?;
        nn_cli
            .send_session_data(srv_node, STREAM_APP, &del_wire)
            .map_err(|e| format!("send DELETE: {e}"))?;
        let mut got_403 = false;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline && !got_403 {
            if let Some(dg) = nn_cli
                .recv_session_data()
                .map_err(|e| format!("recv DELETE resp: {e}"))?
            {
                if dg.stream_id == STREAM_APP {
                    let frame = AppFrame::decode(&dg.payload).map_err(|e| e.to_string())?;
                    if let AppFramePayload::Response(r) = frame.payload {
                        if r.status != 403 || r.body != b"access denied" {
                            return Err(format!("expected 403 access denied, got {}", r.status));
                        }
                        got_403 = true;
                    }
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        if !got_403 {
            return Err("timed out awaiting 403 escalation rejection".into());
        }
        println!("[CLIENT][L7] Attenuated DELETE escalation rejected live with uniform 403");

        // 4c. GET streamed Merkle proofs + incremental verification + 1-bit chunk tamper rejection
        let get_wire = encode_app_request_frame(
            12,
            "GET",
            "/objects/live/sovereign-asset.bin",
            saved_cap.to_vec_copy(),
            Vec::new(),
        )
        .map_err(|e| e.to_string())?;
        nn_cli
            .send_session_data(srv_node, STREAM_APP, &get_wire)
            .map_err(|e| format!("send GET: {e}"))?;
        let mut merkle_bundle = None;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline && merkle_bundle.is_none() {
            if let Some(dg) = nn_cli
                .recv_session_data()
                .map_err(|e| format!("recv GET merkle: {e}"))?
            {
                if dg.stream_id == STREAM_MERKLE {
                    merkle_bundle = Some(decode_merkle_bundle(&dg.payload)?);
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        let (manifest, proofs) = merkle_bundle.ok_or("timed out awaiting Merkle proofs")?;

        // Prove 1-bit tamper on live-received chunk proof is rejected BEFORE delivering bytes
        let mut bad_proof = proofs[1].clone();
        bad_proof.chunk_data[0] ^= 0x01;
        let mut tamper_v = IncrementalMerkleVerifier::new(expected_root, manifest)
            .map_err(|e| format!("inc init: {e}"))?;
        tamper_v
            .verify_next_chunk(&proofs[0])
            .map_err(|e| format!("chunk 0: {e}"))?;
        if tamper_v.verify_next_chunk(&bad_proof).is_ok() {
            return Err("SECURITY FAILURE: tampered Merkle chunk accepted!".into());
        }

        // Now verify all authentic chunks incrementally & assert byte-exact 18 KiB match
        let mut verifier = IncrementalMerkleVerifier::new(expected_root, manifest)
            .map_err(|e| format!("inc init: {e}"))?;
        let mut assembled = Vec::with_capacity(asset_payload.len());
        for p in &proofs {
            let chunk = verifier
                .verify_next_chunk(p)
                .map_err(|e| format!("verify chunk {}: {e}", p.chunk_index))?;
            assembled.extend_from_slice(chunk);
        }
        let final_root = verifier.finish().map_err(|e| format!("merkle finish: {e}"))?;
        if final_root != expected_root || assembled != asset_payload {
            return Err("assembled Merkle payload mismatch".into());
        }
        println!(
            "[CLIENT][L7] Incremental BLAKE3 Merkle VERIFIED {} chunks ({}B byte-exact) + 1-bit chunk tamper REJECTED",
            proofs.len(),
            assembled.len()
        );
    }

    // === STAGE 5: Live RedeemedAegis AGT2 Encrypted Bridge + Tamper/Replay (port_base + 20) ===
    {
        let (punch_agt, agt_psk) =
            derive_ephemeral_channel_keys(&session_secret).map_err(|e| e.to_string())?;
        let agt_carrier = HolepunchUdpCarrier::bind(
            HolepunchConfig::new(agt2_addr, vec![peer_agt2_addr]).with_punch_secret(punch_agt),
        )
        .map_err(|e| format!("agt2 bind: {e}"))?;
        agt_carrier
            .hole_punch_rendezvous(peer_agt2_addr, STAGE_TIMEOUT, Duration::from_millis(20))
            .map_err(|e| format!("agt2 pinhole: {e}"))?;
        let intercept = InterceptingCarrier::new(agt_carrier);

        let mut bridge = AegisTunnelBridge::new(id_cli.clone(), agt_psk, intercept);
        bridge
            .initiate_handshake(
                peer_agt2_addr.to_string(),
                "win-live-origin",
                resolved.target_node,
                resolved.x25519_pub,
            )
            .map_err(|e| format!("agt2 init: {e}"))?;

        let mut sid_opt = None;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline && sid_opt.is_none() {
            bridge.poll_once().map_err(|e| format!("agt2 poll: {e}"))?;
            while let Some(ev) = bridge.pop_event() {
                if let AegisBridgeEvent::SessionEstablished { sid, .. } = ev {
                    sid_opt = Some(sid);
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        let sid = sid_opt.ok_or("AGT2 live handshake timed out on client")?;
        println!("[CLIENT][AEGIS-AGT2] Live Noise_IK + PQ-PSK session sid={sid} OPEN");

        // Send bridged GET over AGT2 and capture first fragment for live replay test
        let req = AegisAppBridge::app_request_to_aegis(
            1,
            &AppRequest {
                caller: id_cli.node_id(),
                resource: "/objects/live/sovereign-asset.bin".into(),
                method: "GET".into(),
                capability_bytes: saved_cap.to_vec_copy(),
                body: Vec::new(),
            },
        )
        .map_err(|e| format!("bridge req: {e}"))?;
        bridge.underlay().arm_capture_next_tx();
        bridge
            .send_request(sid, &req)
            .map_err(|e| format!("agt2 send req: {e}"))?;
        let (agt_dst, captured_agt) = bridge
            .underlay()
            .pop_captured()
            .ok_or("failed capturing AGT2 wire packet")?;

        let mut got_resp = None;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline && got_resp.is_none() {
            bridge.poll_once().map_err(|e| format!("agt2 poll resp: {e}"))?;
            while let Some(ev) = bridge.pop_event() {
                if let AegisBridgeEvent::Response { response, .. } = ev {
                    got_resp = Some(response);
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        let resp = got_resp.ok_or("timed out awaiting AGT2 bridged response")?;
        let policy = AegisBridgePolicy::default();
        let app_resp = AegisAppBridge::aegis_to_app_response(&resp, &policy)
            .map_err(|e| format!("decode bridge resp: {e}"))?;
        if app_resp.status != 200
            || app_resp.body != asset_payload
            || app_resp.content_root_hash != Some(expected_root)
        {
            return Err("AGT2 bridged response body/root mismatch".into());
        }
        // Verify zero X-Aegis-* / Server header disclosure ([F5])
        for (k, _) in &resp.headers {
            let kl = k.to_ascii_lowercase();
            if kl.starts_with("x-aegis-") || kl == "server" || kl == "x-powered-by" {
                return Err(format!("F5 violation: debug header `{k}` leaked"));
            }
        }
        println!(
            "[CLIENT][AEGIS-AGT2] Bridged GET 200 OK ({}B byte-exact, BLAKE3 root matched, zero F5 header leaks)",
            app_resp.body.len()
        );

        // Inject live 1-bit wire tamper AND live verbatim replay across LAN on AGT2
        let tamper_req = AegisAppBridge::app_request_to_aegis(
            2,
            &AppRequest {
                caller: id_cli.node_id(),
                resource: "/objects/live/tamper".into(),
                method: "GET".into(),
                capability_bytes: Vec::new(),
                body: Vec::new(),
            },
        )
        .map_err(|e| format!("tamper req: {e}"))?;
        bridge.underlay().arm_flip_next_tx(20, 0x01);
        bridge
            .send_request(sid, &tamper_req)
            .map_err(|e| format!("send agt2 tamper: {e}"))?;
        thread::sleep(Duration::from_millis(30));
        bridge
            .underlay()
            .inject_raw(&agt_dst, &captured_agt)
            .map_err(|e| format!("inject agt2 replay: {e}"))?;
        thread::sleep(Duration::from_millis(30));

        // Signal done & await server verification of >= 2 rejections
        let done_req = AegisAppBridge::app_request_to_aegis(
            3,
            &AppRequest {
                caller: id_cli.node_id(),
                resource: "/objects/live/done".into(),
                method: "GET".into(),
                capability_bytes: Vec::new(),
                body: Vec::new(),
            },
        )
        .map_err(|e| format!("done req: {e}"))?;
        bridge
            .send_request(sid, &done_req)
            .map_err(|e| format!("send done req: {e}"))?;

        let mut done_ack = false;
        let deadline = Instant::now() + STAGE_TIMEOUT;
        while Instant::now() < deadline && !done_ack {
            bridge.poll_once().map_err(|e| format!("agt2 done poll: {e}"))?;
            while let Some(ev) = bridge.pop_event() {
                if let AegisBridgeEvent::Response { response, .. } = ev {
                    if response.req_id == 3 && response.status == 200 {
                        done_ack = true;
                    }
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        if !done_ack {
            return Err("server did not confirm AGT2 live tamper/replay rejection".into());
        }
        println!("[CLIENT][AEGIS-AGT2] Live LAN AGT2 tamper & replay rejection confirmed by Linux server");
    }

    drop(saved_cap);
    println!("[CLIENT] ALL 7 LAYERS + LIVE 2-MACHINE PROOFS PASSED — cleaning up ephemeral keys");
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("rnet-live argument error: {e}");
            std::process::exit(2);
        }
    };

    if args.role == "gen-secret" {
        let secret = SecretBytes::<32>::random();
        if let Err(e) = write_ephemeral_secret_file(&args.secret_file, &secret) {
            eprintln!("gen-secret failed: {e}");
            std::process::exit(1);
        }
        println!("Generated 0600/owner-only ephemeral secret at {}", args.secret_file.display());
        return;
    }

    let result = match args.role.as_str() {
        "server" => run_server(&args),
        "client" => run_client(&args),
        other => Err(format!("unknown --role `{other}` (use server|client|gen-secret)")),
    };

    // Always clean up public bootstrap descriptor on exit; EphemeralKeyGuard handles private keyfile
    scrub_and_remove_file(&args.pub_out);
    if let Err(e) = result {
        eprintln!("[{}] FAILED: {e}", args.role.to_uppercase());
        std::process::exit(1);
    }
}
