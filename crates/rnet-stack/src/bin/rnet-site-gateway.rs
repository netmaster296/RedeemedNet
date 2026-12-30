//! Standing hardened HTTP/1.1 -> 7-layer RedeemedNet static-site gateway daemon
//! (`rnet-site-gateway`).
//!
//! Accepts bounded, Slowloris-hardened, smuggling-resistant HTTP/1.1 `GET`/`HEAD`
//! traffic on `--http-bind`, resolves the site origin via `rnet-name` (blinded DHT
//! + 256-bit SMT + 2/3 witness quorum), verifies live `rnet-l2` + `rnet-l3`
//! (`wc_mac_m127` Hop Fields + geofence), fetches assets over `newnet` Wire v2
//! BBRv1 + `rnet-app` read-only capability tokens, and runs `IncrementalMerkleVerifier`
//! over every 4 KiB BLAKE3 chunk BEFORE writing a single HTTP response byte.
#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use rnet_core::types::{AsId, JurisdictionTag};
use rnet_stack::{
    default_gateway_max_asset_bytes, format_pin_summary, generate_site_identity_keypair,
    parse_jurisdiction, run_site_gateway_blocking, SiteGatewayConfig, DEFAULT_FETCH_TIMEOUT,
    DEFAULT_HTTP_IO_TIMEOUT, DEFAULT_SITE_CSP, DEFAULT_SITE_PERMISSIONS_POLICY,
    DEFAULT_SITE_REFERRER_POLICY, MAX_GATEWAY_CONNS,
};

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \x20 rnet-site-gateway --keygen --identity-key <PATH> --pub-out <PATH> [--label <NAME>] [--as-id <U32>] [--jurisdiction <US|CH|...>]\n\
         \x20 rnet-site-gateway --http-bind <IP:PORT> --bind-ip <IP> --peer-ip <IP> \\\n\
         \x20   --l2-port <PORT> --newnet-port <PORT> --site-domains <d1,d2,...> \\\n\
         \x20   --allowed-hosts <h1,h2,...> --identity-key <PATH> --peer-pub <PATH> \\\n\
         \x20   [--as-id <U32>] [--jurisdiction <TAG>] [--allowed-jurisdictions <US,...>] \\\n\
         \x20   [--secret-file <PATH>] [--holepunch] [--max-conns <1..64>] [--io-timeout-secs <N>] \\\n\
         \x20   [--csp <POLICY>] [--permissions-policy <POLICY>] [--referrer-policy <POLICY>] [--allow-any-port]"
    );
}

fn run() -> Result<(), String> {
    let mut keygen = false;
    let mut holepunch = false;
    let mut enforce_safe_ports = true;

    let mut label = "rnet-site-gateway".to_string();
    let mut http_bind: Option<SocketAddr> = None;
    let mut bind_ip: Option<IpAddr> = None;
    let mut peer_ip: Option<IpAddr> = None;
    let mut l2_port: u16 = 19_041;
    let mut peer_l2_port: Option<u16> = None;
    let mut newnet_port: u16 = 19_051;
    let mut peer_newnet_port: Option<u16> = None;
    let mut as_id: u32 = 64_512;
    let mut jurisdiction = JurisdictionTag::US;
    let mut allowed_jurisdictions: Option<Vec<JurisdictionTag>> = None;
    let mut site_domains: Vec<String> = Vec::new();
    let mut allowed_hosts: Vec<String> = Vec::new();
    let mut identity_key_path: Option<PathBuf> = None;
    let mut pub_out_path: Option<PathBuf> = None;
    let mut peer_pub_path: Option<PathBuf> = None;
    let mut secret_file_path: Option<PathBuf> = None;
    let mut max_conns: usize = MAX_GATEWAY_CONNS;
    let mut io_timeout = DEFAULT_HTTP_IO_TIMEOUT;
    let mut csp: Option<String> = Some(DEFAULT_SITE_CSP.to_string());
    let mut permissions_policy: Option<String> = Some(DEFAULT_SITE_PERMISSIONS_POLICY.to_string());
    let mut referrer_policy: String = DEFAULT_SITE_REFERRER_POLICY.to_string();

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "--keygen" => keygen = true,
            "--holepunch" => holepunch = true,
            "--allow-any-port" => enforce_safe_ports = false,
            "--label" => label = it.next().ok_or("missing value for --label")?,
            "--http-bind" => {
                let v = it.next().ok_or("missing value for --http-bind")?;
                http_bind = Some(v.parse().map_err(|e| format!("invalid --http-bind: {e}"))?);
            }
            "--bind-ip" => {
                let v = it.next().ok_or("missing value for --bind-ip")?;
                bind_ip = Some(v.parse().map_err(|e| format!("invalid --bind-ip: {e}"))?);
            }
            "--peer-ip" => {
                let v = it.next().ok_or("missing value for --peer-ip")?;
                peer_ip = Some(v.parse().map_err(|e| format!("invalid --peer-ip: {e}"))?);
            }
            "--l2-port" => {
                let v = it.next().ok_or("missing value for --l2-port")?;
                l2_port = v.parse().map_err(|e| format!("invalid --l2-port: {e}"))?;
            }
            "--peer-l2-port" => {
                let v = it.next().ok_or("missing value for --peer-l2-port")?;
                peer_l2_port = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --peer-l2-port: {e}"))?,
                );
            }
            "--newnet-port" => {
                let v = it.next().ok_or("missing value for --newnet-port")?;
                newnet_port = v
                    .parse()
                    .map_err(|e| format!("invalid --newnet-port: {e}"))?;
            }
            "--peer-newnet-port" => {
                let v = it.next().ok_or("missing value for --peer-newnet-port")?;
                peer_newnet_port = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --peer-newnet-port: {e}"))?,
                );
            }
            "--as-id" => {
                let v = it.next().ok_or("missing value for --as-id")?;
                as_id = v.parse().map_err(|e| format!("invalid --as-id: {e}"))?;
            }
            "--jurisdiction" => {
                let v = it.next().ok_or("missing value for --jurisdiction")?;
                jurisdiction = parse_jurisdiction(&v).map_err(|e| e.to_string())?;
            }
            "--allowed-jurisdictions" => {
                let v = it.next().ok_or("missing value for --allowed-jurisdictions")?;
                let mut list = Vec::new();
                for item in v.split(',') {
                    if !item.trim().is_empty() {
                        list.push(parse_jurisdiction(item).map_err(|e| e.to_string())?);
                    }
                }
                allowed_jurisdictions = Some(list);
            }
            "--site-domains" => {
                let v = it.next().ok_or("missing value for --site-domains")?;
                for d in v.split(',') {
                    let t = d.trim();
                    if !t.is_empty() {
                        site_domains.push(t.to_string());
                    }
                }
            }
            "--allowed-hosts" => {
                let v = it.next().ok_or("missing value for --allowed-hosts")?;
                for h in v.split(',') {
                    let t = h.trim();
                    if !t.is_empty() {
                        allowed_hosts.push(t.to_string());
                    }
                }
            }
            "--identity-key" => {
                identity_key_path = Some(PathBuf::from(
                    it.next().ok_or("missing value for --identity-key")?,
                ));
            }
            "--pub-out" => {
                pub_out_path = Some(PathBuf::from(
                    it.next().ok_or("missing value for --pub-out")?,
                ));
            }
            "--peer-pub" => {
                peer_pub_path = Some(PathBuf::from(
                    it.next().ok_or("missing value for --peer-pub")?,
                ));
            }
            "--secret-file" => {
                secret_file_path = Some(PathBuf::from(
                    it.next().ok_or("missing value for --secret-file")?,
                ));
            }
            "--max-conns" => {
                let v = it.next().ok_or("missing value for --max-conns")?;
                max_conns = v.parse().map_err(|e| format!("invalid --max-conns: {e}"))?;
            }
            "--io-timeout-secs" => {
                let v = it.next().ok_or("missing value for --io-timeout-secs")?;
                let secs: u64 = v
                    .parse()
                    .map_err(|e| format!("invalid --io-timeout-secs: {e}"))?;
                io_timeout = Duration::from_secs(secs.clamp(1, 30));
            }
            "--csp" => {
                let v = it.next().ok_or("missing value for --csp")?;
                csp = if v.is_empty() { None } else { Some(v) };
            }
            "--permissions-policy" => {
                let v = it.next().ok_or("missing value for --permissions-policy")?;
                permissions_policy = if v.is_empty() { None } else { Some(v) };
            }
            "--referrer-policy" => {
                referrer_policy = it.next().ok_or("missing value for --referrer-policy")?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    if keygen {
        let key_path = identity_key_path.ok_or("--keygen requires --identity-key")?;
        let pub_path = pub_out_path.ok_or("--keygen requires --pub-out")?;
        let pin = generate_site_identity_keypair(
            &key_path,
            &pub_path,
            &label,
            AsId(as_id),
            jurisdiction,
        )
        .map_err(|e| e.to_string())?;
        println!(
            "[rnet-site-gateway] generated keypair {} (key={}, pub={})",
            format_pin_summary(&pin),
            key_path.display(),
            pub_path.display()
        );
        return Ok(());
    }

    let cfg = SiteGatewayConfig {
        http_bind: http_bind.ok_or("missing --http-bind")?,
        bind_ip: bind_ip.ok_or("missing --bind-ip")?,
        peer_ip: peer_ip.ok_or("missing --peer-ip")?,
        l2_port,
        peer_l2_port: peer_l2_port.unwrap_or(l2_port),
        newnet_port,
        peer_newnet_port: peer_newnet_port.unwrap_or(newnet_port),
        as_id: AsId(as_id),
        jurisdiction,
        allowed_jurisdictions: allowed_jurisdictions.unwrap_or_else(|| vec![jurisdiction]),
        site_domains,
        allowed_hosts,
        identity_key_path: identity_key_path.ok_or("missing --identity-key")?,
        peer_pub_path: peer_pub_path.ok_or("missing --peer-pub")?,
        secret_file_path,
        holepunch,
        enforce_safe_ports,
        max_conns,
        max_asset_bytes: default_gateway_max_asset_bytes(),
        http_io_timeout: io_timeout,
        fetch_timeout: DEFAULT_FETCH_TIMEOUT,
        csp,
        permissions_policy,
        referrer_policy,
    };

    println!(
        "[rnet-site-gateway] starting (backend={}, http={}, l2={}:{}, newnet={}:{}, as={}, jur={}, hosts={}, holepunch={})",
        rnet_asm::active_backend(),
        cfg.http_bind,
        cfg.bind_ip,
        cfg.l2_port,
        cfg.bind_ip,
        cfg.newnet_port,
        cfg.as_id.0,
        cfg.jurisdiction,
        cfg.allowed_hosts.len(),
        cfg.holepunch
    );

    let shutdown = Arc::new(AtomicBool::new(false));
    run_site_gateway_blocking(cfg, shutdown).map_err(|e| e.to_string())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("[rnet-site-gateway][ERROR] {e}");
        std::process::exit(1);
    }
}
