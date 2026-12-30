//! Standing 7-layer RedeemedNet static-site origin daemon (`rnet-site-origin`).
//!
//! Serves an immutable BLAKE3 Merkle-committed static site directory exclusively
//! over all 7 layers of RedeemedNet (`rnet-name`, `rnet-l2`, `rnet-l3`, `newnet`,
//! `rnet-app` read-only attenuated capabilities + 4 KiB Merkle chunk proofs).
//! All bind addresses, ports, site directories, domains, and keyfile paths are
//! supplied explicitly via CLI flags (zero hardcoded keys, IPs, or paths).
#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use rnet_core::crypto::SecretBytes;
use rnet_core::types::{AsId, JurisdictionTag};
use rnet_stack::{
    format_pin_summary, generate_site_identity_keypair, parse_jurisdiction,
    run_site_origin_blocking, write_ephemeral_secret_file, SiteCatalogConfig, SiteOriginConfig,
};

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \x20 rnet-site-origin --keygen --identity-key <PATH> --pub-out <PATH> [--label <NAME>] [--as-id <U32>] [--jurisdiction <US|CH|...>]\n\
         \x20 rnet-site-origin --gen-secret --secret-file <PATH>\n\
         \x20 rnet-site-origin --bind-ip <IP> --peer-ip <IP> --l2-port <PORT> --newnet-port <PORT> \\\n\
         \x20   --site-dir <DIR> --site-domains <d1,d2,...> --identity-key <PATH> --peer-pub <PATH> \\\n\
         \x20   [--as-id <U32>] [--jurisdiction <TAG>] [--allowed-jurisdictions <US,...>] \\\n\
         \x20   [--secret-file <PATH>] [--holepunch] [--allow-any-port]"
    );
}

fn run() -> Result<(), String> {
    let mut keygen = false;
    let mut gen_secret = false;
    let mut holepunch = false;
    let mut enforce_safe_ports = true;

    let mut label = "rnet-site-origin".to_string();
    let mut bind_ip: Option<IpAddr> = None;
    let mut peer_ip: Option<IpAddr> = None;
    let mut l2_port: u16 = 19_040;
    let mut peer_l2_port: Option<u16> = None;
    let mut newnet_port: u16 = 19_050;
    let mut peer_newnet_port: Option<u16> = None;
    let mut as_id: u32 = 64_513;
    let mut jurisdiction = JurisdictionTag::US;
    let mut allowed_jurisdictions: Option<Vec<JurisdictionTag>> = None;
    let mut site_dir: Option<PathBuf> = None;
    let mut site_domains: Vec<String> = Vec::new();
    let mut identity_key_path: Option<PathBuf> = None;
    let mut pub_out_path: Option<PathBuf> = None;
    let mut peer_pub_path: Option<PathBuf> = None;
    let mut secret_file_path: Option<PathBuf> = None;

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "--keygen" => keygen = true,
            "--gen-secret" => gen_secret = true,
            "--holepunch" => holepunch = true,
            "--allow-any-port" => enforce_safe_ports = false,
            "--label" => label = it.next().ok_or("missing value for --label")?,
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
            "--site-dir" => {
                site_dir = Some(PathBuf::from(
                    it.next().ok_or("missing value for --site-dir")?,
                ));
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
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    if gen_secret {
        let sf = secret_file_path.ok_or("--gen-secret requires --secret-file")?;
        let secret = SecretBytes::<32>::random();
        write_ephemeral_secret_file(&sf, &secret).map_err(|e| e.to_string())?;
        println!("[rnet-site-origin] generated 0600 secret at {}", sf.display());
        return Ok(());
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
            "[rnet-site-origin] generated keypair {} (key={}, pub={})",
            format_pin_summary(&pin),
            key_path.display(),
            pub_path.display()
        );
        return Ok(());
    }

    let cfg = SiteOriginConfig {
        bind_ip: bind_ip.ok_or("missing --bind-ip")?,
        peer_ip: peer_ip.ok_or("missing --peer-ip")?,
        l2_port,
        peer_l2_port: peer_l2_port.unwrap_or(l2_port),
        newnet_port,
        peer_newnet_port: peer_newnet_port.unwrap_or(newnet_port),
        as_id: AsId(as_id),
        jurisdiction,
        allowed_jurisdictions: allowed_jurisdictions.unwrap_or_else(|| vec![jurisdiction]),
        site_dir: site_dir.ok_or("missing --site-dir")?,
        site_domains,
        identity_key_path: identity_key_path.ok_or("missing --identity-key")?,
        peer_pub_path: peer_pub_path.ok_or("missing --peer-pub")?,
        secret_file_path,
        holepunch,
        enforce_safe_ports,
        catalog_config: SiteCatalogConfig::default(),
    };

    println!(
        "[rnet-site-origin] starting (backend={}, l2={}:{}, newnet={}:{}, as={}, jur={}, domains={}, holepunch={})",
        rnet_asm::active_backend(),
        cfg.bind_ip,
        cfg.l2_port,
        cfg.bind_ip,
        cfg.newnet_port,
        cfg.as_id.0,
        cfg.jurisdiction,
        cfg.site_domains.len(),
        cfg.holepunch
    );

    let shutdown = Arc::new(AtomicBool::new(false));
    run_site_origin_blocking(cfg, shutdown).map_err(|e| e.to_string())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("[rnet-site-origin][ERROR] {e}");
        std::process::exit(1);
    }
}
