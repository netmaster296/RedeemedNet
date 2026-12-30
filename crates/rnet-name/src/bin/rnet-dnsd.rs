//! Standing Sovereign `.rnet` OS Resolver Daemon (`rnet-dnsd`).
//!
//! Resolves `.rnet` names via the full cryptographic RedeemedNet L5.5 stack:
//! `ZoneAuthority` -> 256-bit `SparseMerkleTree` -> 2/3 `WitnessPolicy` quorum STHs
//! -> blinded AEAD `DhtCluster` -> `SovereignResolver` -> hardened opt-in `LegacyDnsStub`.
//!
//! Fails closed on non-loopback bind addresses unless `--allow-non-loopback` is supplied,
//! requires explicit `--enable-legacy-dns` opt-in (`SEC-NAME-05`), and never serves
//! non-`.rnet` recursive queries (`RCODE 5 REFUSED`, `resp <= req`).
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rnet_name::dnsd::{
    generate_dnsd_keydir, load_dnsd_keydir, load_zone_file, run_dnsd_blocking, DnsdConfig,
    DnsdEngine, DEFAULT_DNSD_BIND, DEFAULT_RATE_BURST, DEFAULT_RATE_REFILL_PER_SEC,
    DEFAULT_RECORD_TTL_SECS, DEFAULT_RECORD_VALIDITY_SECS, DEFAULT_REFRESH_BEFORE_EXPIRY_SECS,
};

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \x20 rnet-dnsd --keygen-dir <DIR>\n\
         \x20 rnet-dnsd --zone-file <PATH> --key-dir <DIR> --enable-legacy-dns \\\n\
         \x20   [--bind <IP:PORT>] [--allow-non-loopback] \\\n\
         \x20   [--ttl-secs <1..=60>] [--validity-secs <60..=86400>] \\\n\
         \x20   [--refresh-before-secs <N>] [--rate-burst <N>] [--rate-per-sec <N>]\n\
         \n\
         Zone file line format (<= 64 KiB, <= 256 entries, '#' comments allowed):\n\
         \x20 example.rnet 192.0.2.10 19001 64512\n\
         \x20 api.example.rnet 198.51.100.20 443 AS64513\n\
         \n\
         Defaults:\n\
         \x20 --bind {DEFAULT_DNSD_BIND} (non-loopback refused unless --allow-non-loopback)\n\
         \x20 --ttl-secs {DEFAULT_RECORD_TTL_SECS}  --validity-secs {DEFAULT_RECORD_VALIDITY_SECS}  --refresh-before-secs {DEFAULT_REFRESH_BEFORE_EXPIRY_SECS}\n\
         \x20 --rate-burst {DEFAULT_RATE_BURST}  --rate-per-sec {DEFAULT_RATE_REFILL_PER_SEC}"
    );
}

fn run() -> Result<(), String> {
    let mut keygen_dir: Option<PathBuf> = None;
    let mut key_dir: Option<PathBuf> = None;
    let mut zone_file: Option<PathBuf> = None;
    let mut cfg = DnsdConfig::default();

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "--keygen-dir" => {
                keygen_dir = Some(PathBuf::from(
                    it.next().ok_or("missing value for --keygen-dir")?,
                ));
            }
            "--key-dir" => {
                key_dir = Some(PathBuf::from(
                    it.next().ok_or("missing value for --key-dir")?,
                ));
            }
            "--zone-file" => {
                zone_file = Some(PathBuf::from(
                    it.next().ok_or("missing value for --zone-file")?,
                ));
            }
            "--bind" => {
                let raw = it.next().ok_or("missing value for --bind")?;
                cfg.bind = raw
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --bind address: {e}"))?;
            }
            "--allow-non-loopback" => {
                cfg.allow_non_loopback = true;
            }
            "--enable-legacy-dns" => {
                cfg.enable_legacy_dns = true;
            }
            "--ttl-secs" => {
                let raw = it.next().ok_or("missing value for --ttl-secs")?;
                cfg.default_ttl_secs = raw
                    .parse()
                    .map_err(|e| format!("invalid --ttl-secs: {e}"))?;
            }
            "--validity-secs" => {
                let raw = it.next().ok_or("missing value for --validity-secs")?;
                cfg.record_validity_secs = raw
                    .parse()
                    .map_err(|e| format!("invalid --validity-secs: {e}"))?;
            }
            "--refresh-before-secs" => {
                let raw = it.next().ok_or("missing value for --refresh-before-secs")?;
                cfg.refresh_before_expiry_secs = raw
                    .parse()
                    .map_err(|e| format!("invalid --refresh-before-secs: {e}"))?;
            }
            "--rate-burst" => {
                let raw = it.next().ok_or("missing value for --rate-burst")?;
                cfg.rate_burst = raw
                    .parse()
                    .map_err(|e| format!("invalid --rate-burst: {e}"))?;
            }
            "--rate-per-sec" => {
                let raw = it.next().ok_or("missing value for --rate-per-sec")?;
                cfg.rate_refill_per_sec = raw
                    .parse()
                    .map_err(|e| format!("invalid --rate-per-sec: {e}"))?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    if let Some(dir) = keygen_dir {
        let ks = generate_dnsd_keydir(&dir).map_err(|e| e.to_string())?;
        println!(
            "[rnet-dnsd] generated 0600/owner-only keyfiles in {} (zone_key={}, witnesses=[{}, {}, {}])",
            dir.display(),
            ks.zone_key(),
            ks.witnesses[0].node_id().short_hex(),
            ks.witnesses[1].node_id().short_hex(),
            ks.witnesses[2].node_id().short_hex(),
        );
        return Ok(());
    }

    if !cfg.enable_legacy_dns {
        return Err(
            "refusing to start legacy UDP DNS bridge without explicit --enable-legacy-dns opt-in (SEC-NAME-05)"
                .to_string(),
        );
    }
    let zone_path = zone_file.ok_or("missing required --zone-file <PATH>")?;
    let keys_path = key_dir.ok_or("missing required --key-dir <DIR>")?;

    cfg.validate().map_err(|e| e.to_string())?;
    let entries = load_zone_file(&zone_path).map_err(|e| e.to_string())?;
    let keyset = load_dnsd_keydir(&keys_path).map_err(|e| e.to_string())?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1);

    let engine = DnsdEngine::new(cfg, keyset, entries, now_unix).map_err(|e| e.to_string())?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let _ = run_dnsd_blocking(engine, shutdown).map_err(|e| e.to_string())?;
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("[rnet-dnsd][ERROR] {e}");
        std::process::exit(1);
    }
}
