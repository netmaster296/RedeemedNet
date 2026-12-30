# RedeemedNet

**RedeemedNet** is a clean-room Rust + x86_64 inline-assembly networking suite that replaces every remaining legacy Internet layer—**L2 (Ethernet/ARP/STP)**, **L3 (IP/BGP/NAT)**, **L5.5 (DNS/WebPKI)**, and **L7 (HTTP/Cookies)**—and links end-to-end with **`netmaster296/newnet`** (L4/L5) and **`RedeemedAegis`** (L7 Edge Cloud), verified live across Windows (`x86_64-pc-windows-msvc`) and Linux (`x86_64-unknown-linux-gnu`).

> **License:** `PR-SCL v1.0` (Network-Copyleft, Anti-Capture Edition — see [`LICENSE`](LICENSE)) | **Memory Safety:** `#![forbid(unsafe_code)]` across 6 of 7 crates and across **all 7 crates** under `--no-default-features` | **Security Audit:** **43/43 Gates PASS, 49/49 Findings Remediated (0 Open)** | **Tests:** **92/92 PASS** (Win64 MSVC + Linux x86_64 GNU, 0 warnings).

---

## Full 7-Layer Re-Engineered Stack Architecture

```mermaid
flowchart TD
    L7Edge["RedeemedAegis Edge Cloud (AGT2 Tunnel / EdgePop / WAF / KV)"]
    L7App["L7: rnet-app (RNAP — Attenuable Capabilities + BLAKE3 Merkle Chunks)"]
    L55Name["L5.5: rnet-name (RNNM — Blinded Kademlia DHT + 256-bit SMT + Witnesses)"]
    L4Session["L4/L5: netmaster296/newnet (NEW1 — Noise_IK + BBRv1 + NEWNET-CERT1)"]
    L3Net["L3: rnet-l3 (RNL3 — Signed SCION PCBs + M127 Hop Fields + Geofencing)"]
    L2Link["L2: rnet-l2 (RNL2 — Quad-DH Links + uRPF + Dijkstra ECMP DAG)"]
    Underlay["UnderlayCarrier (UDP Holepunch 19000-19100 / In-Memory Bus)"]
    Core["Foundation: rnet-core (Identities, WireReader/Writer, Ratchet, Cookies, Traits)"]
    Asm["Kernels: rnet-asm (Win64 + Linux SysV AVX2 / SSE4.2 / M127 ASM + SPSC Ring)"]

    L7Edge <-->|"AegisAppBridge / AGT2"| L7App
    L7App -->|"Capability-Authorized RPC & Objects"| L4Session
    L55Name -.->|"Resolves NodeId, AsId, Ed25519/X25519 Keys"| L4Session
    L55Name -.->|"Locator Hints & Policy"| L3Net
    L4Session -->|"SessionDatagram"| L3Net
    L3Net -->|"PathPacket"| L2Link
    L2Link -->|"LinkFrame"| Underlay
    L7App -.-> Core
    L55Name -.-> Core
    L3Net -.-> Core
    L2Link -.-> Core
    Core --> Asm
```

---

## Crate Overview

| Crate | Replaces | Wire Magic | Safety Policy | Key Capabilities |
| :--- | :--- | :---: | :--- | :--- |
| **`rnet-asm`** | Unaccelerated hot loops | — | Dual-backend (`forbid(unsafe_code)` with `--no-default-features`) | Runtime CPUID, Win64 + SysV ABI-safe AVX2 XOR/LPM, register-resident $\mathbb{F}_{2^{127}-1}$ `wc_mac_m127`, SSE4.2 `crc32c`, branchless `ct_eq_16`/`32`, `cld; rep stosb` `secure_zero`, `lfence; rdtsc`, pure-safe lock-free `SpscPacketRing` |
| **`rnet-core`** | Ad-hoc parsing & key handling | `RNAR` | `#![forbid(unsafe_code)]` | `RnetIdentity` (Ed25519+X25519, `newnet` exact-key binding, `0600`/`icacls` keyfiles), bounded big-endian `WireReader`/`WireWriter`, `ForwardSecretRatchet`, `ReplayWindow256`, rotating `CookieEngine`, cross-layer traits |
| **`rnet-l2`** | Ethernet / ARP / STP / MACsec | `RNL2` | `#![forbid(unsafe_code)]` | Stateless anti-amplification cookies (`0.28x`), Quad-DH + Ed25519 mutual link auth, `ForwardSecretRatchet` + header AAD, strict symmetric uRPF, broadcast-free Dijkstra ECMP DAG + `hop_limit` |
| **`rnet-l3`** | IPv4/IPv6 / BGP-4 / NAT | `RNL3` | `#![forbid(unsafe_code)]` | Chained Ed25519 Path Construction Beacons (PCBs), per-AS `wc_mac_m127` Hop Fields, stateless line-rate `BorderRouter`, mandatory `AsHostCert` source auth, `JurisdictionTag` geofencing, `LegacyBorderTranslator` (AVX2 LPM) |
| **`rnet-name`** | DNS / DNSSEC / WebPKI CAs | `RNNM` | `#![forbid(unsafe_code)]` | Self-certifying zones, blinded BLAKE3 + ChaCha20-Poly1305 DHT storage, signed S/Kademlia RPC challenges + AS-diverse k-buckets, 256-bit SMT + witness-quorum STHs + RFC 6962 consistency/tip proofs, plus standing `.rnet` OS split-DNS daemon (`rnet-dnsd`) |
| **`rnet-app`** | HTTP/1.1 / Cookies / Bearer | `RNAP` | `#![forbid(unsafe_code)]` | Ed25519 + Macaroon strictly monotonic attenuable capabilities bound to `(holder, audience, session)`, incremental per-chunk BLAKE3 Merkle streaming, bounded `AppStreamMux`, hardened `AegisBridgeAdapter` |
| **`rnet-stack`** | OS socket glue | `RNST` | `#![forbid(unsafe_code)]` | Unified 7-layer composition, `NewnetSessionAdapter` (Wire v2 BBRv1), `AegisAppBridge`/`AegisTunnelBridge` (`AGT2`), `HolepunchUdpCarrier`, `rnet-live` 2-machine runner, plus standing 7-layer static-site (`rnet-site-*`), dynamic reverse-proxy (`rnet-proxy-*`), and zero-RAM multi-GB Range streaming (`rnet-stream-*`) daemons |

---

## Dual-OS Verification & Test Matrix (`92/92 PASS`, `0` Warnings)

Verified under `RUSTFLAGS="-D warnings"` across **default (`asm-accel`)**, **`--no-default-features` (`forbid(unsafe_code)`)**, and **`--release` (`-O3`, thin LTO)** on both **Windows 11 x64 MSVC** (`rustc 1.99.0`) and **Ubuntu 24.04 Linux x86_64 GNU** (`rustc 1.101.0`):

| Crate | Automated Tests | Audit Findings Caught & Remediated | Win64 MSVC | Linux x86_64 GNU |
| :--- | :---: | :---: | :---: | :---: |
| `rnet-asm` | 6 | 1 (`FINDING-ASM-1`) | PASS | PASS |
| `rnet-core` | 6 | 3 (`FINDING-CORE-1..3`) | PASS | PASS |
| `rnet-l2` | 10 | 3 (`FINDING-L2-1..3`) | PASS | PASS |
| `rnet-l3` | 10 | 2 (`FINDING-L3-1..2`) | PASS | PASS |
| `rnet-name` | 13 | 9 (`FINDING-NAME-1..4`, `2b`, `FINDING-DNSD-1..4`) | PASS | PASS |
| `rnet-app` | 9 | 4 (`FINDING-APP-1..4`) | PASS | PASS |
| `rnet-stack` | 38 | 27 (`FINDING-STACK-1..6`, `W4-1..9`, `W5-1..4`, `W5S-1..4`, `W5P-1..4`) + `F15` | PASS | PASS |
| **Total** | **92** | **49 / 49 Remediated (0 Open)** | **92/92 PASS** | **92/92 PASS** |

---

## Dual-Backend x86_64 ASM Benchmarks (Release `-O3`, Thin LTO)

Every assembly kernel is verified bit-for-bit identical against its pure-safe Rust scalar reference on both Windows x64 MSVC and Linux x86_64 System V ABI:

| Kernel (`rnet-asm`) | Win64 MSVC (Ryzen 9 7900X) | Linux x86_64 GNU (Ryzen 9 3900X) |
| :--- | :--- | :--- |
| **`wc_mac_m127` (4 KiB)** | **2.74 GB/s** vs 0.88 GB/s scalar (**3.12x**) | **2.66 GB/s** vs 0.85 GB/s scalar (**3.14x**) |
| **`crc32c` (4 KiB)** | **2.65 GB/s** vs 0.26 GB/s scalar (**10.16x**) | **3.37 GB/s** vs 0.25 GB/s scalar (**13.32x**) |
| **`xor_distance_32 + common_prefix_len_32`** | **175.17 Mops/s** (`26.8 cyc/op`, **1.02x**) | **162.44 Mops/s** (`23.5 cyc/op`, **1.19x**) |
| **`SpscPacketRing` (128B, lock-free safe Atomics)** | **14.74 Mpkt/s** (**1.89 GB/s**) | **16.93 Mpkt/s** (**2.17 GB/s**) |

---

## Quickstart & Verification Commands

```bash
# 1. Run full workspace test suite with x86_64 ASM acceleration (default)
RUSTFLAGS="-D warnings" cargo test --workspace

# 2. Run full workspace in 100% pure-safe Rust mode (forbid(unsafe_code) everywhere)
RUSTFLAGS="-D warnings" cargo test --workspace --no-default-features

# 3. Run release-mode (-O3, thin LTO) tests
cargo test --workspace --release

# 4. Run x86_64 ASM vs pure-safe scalar microbenchmarks
cargo run --release -p rnet-asm --example bench
```

### Live 2-Machine Cross-Host Runner (`rnet-live`)

`rnet-live` runs the full 7-layer stack (`rnet-name -> rnet-l2 -> rnet-l3 -> newnet -> rnet-app -> RedeemedAegis`) live across two machines over safe UDP ports (`19000..=19100`) using simultaneous UDP hole-punching (zero firewall modifications), ephemeral `OsRng` keys (`0600` / owner-only `icacls`, scrubbed & unlinked on exit), inline wire tamper/replay proofs, and Win64 <-> Linux ASM parity checks:

```bash
# 1. Generate a temporary shared bootstrap secret (0600 / owner-only ACL)
cargo run --release -p rnet-stack --bin rnet-live -- \
  --role gen-secret --secret-file /tmp/rnet-shared.secret

# 2. Copy the secret to the peer over SSH (0600), then launch server on Linux (e.g. 198.51.100.20)
cargo run --release -p rnet-stack --bin rnet-live -- \
  --role server --bind-ip 198.51.100.20 --peer-ip 192.0.2.10 --port-base 19010 \
  --secret-file /tmp/rnet-shared.secret --pub-out /tmp/srv.pub --peer-pub /tmp/cli.pub \
  --ephem-key /tmp/srv.ephem.key

# 3. Launch client on Windows (e.g. 192.0.2.10) and exchange public-only descriptors (*.pub)
cargo run --release -p rnet-stack --bin rnet-live -- \
  --role client --bind-ip 192.0.2.10 --peer-ip 198.51.100.20 --port-base 19010 \
  --secret-file rnet-shared.secret --pub-out cli.pub --peer-pub srv.pub \
  --ephem-key cli.ephem.key
```

### Standing 7-Layer Static-Site Origin & Hardened HTTP/1.1 Gateway (`rnet-site-origin` + `rnet-site-gateway`)

Serve any static site directory end-to-end through all 7 layers of RedeemedNet (`rnet-name` blinded SMT/witness zone -> `rnet-l2` Quad-DH -> `rnet-l3` `wc_mac_m127` Hop Fields + geofence -> `newnet` Wire v2 BBRv1 -> `rnet-app` read-only attenuated capabilities + 4 KiB BLAKE3 Merkle chunk proofs) behind a Slowloris- & smuggling-hardened HTTP/1.1 gateway:

```bash
# 1. Generate persistent owner-only (0600 / icacls) identities for Origin & Gateway
cargo run --release -p rnet-stack --bin rnet-site-origin -- \
  --keygen --identity-key /etc/redeemednet/site-origin.key --pub-out /etc/redeemednet/site-origin.pub --as-id 64513 --jurisdiction US
cargo run --release -p rnet-stack --bin rnet-site-gateway -- \
  --keygen --identity-key /etc/redeemednet/site-gateway.key --pub-out /etc/redeemednet/site-gateway.pub --as-id 64512 --jurisdiction US

# 2. Launch Origin serving /srv/example-site (e.g. on host 198.51.100.20, or 127.0.0.1 for local backhaul)
cargo run --release -p rnet-stack --bin rnet-site-origin -- \
  --bind-ip 198.51.100.20 --peer-ip 192.0.2.10 --l2-port 19040 --peer-l2-port 19041 \
  --newnet-port 19050 --peer-newnet-port 19051 --as-id 64513 --jurisdiction US --allowed-jurisdictions US \
  --site-dir /srv/example-site --site-domains example.com,www.example.com,example.rnet \
  --identity-key /etc/redeemednet/site-origin.key --peer-pub /etc/redeemednet/site-gateway.pub

# 3. Launch hardened HTTP/1.1 Gateway (e.g. on host 192.0.2.10, exposing 127.0.0.1:19080)
cargo run --release -p rnet-stack --bin rnet-site-gateway -- \
  --http-bind 127.0.0.1:19080 --bind-ip 192.0.2.10 --peer-ip 198.51.100.20 \
  --l2-port 19041 --peer-l2-port 19040 --newnet-port 19051 --peer-newnet-port 19050 \
  --as-id 64512 --jurisdiction US --allowed-jurisdictions US \
  --site-domains example.com,www.example.com,example.rnet \
  --allowed-hosts example.com,www.example.com,example.rnet,127.0.0.1 \
  --identity-key /etc/redeemednet/site-gateway.key --peer-pub /etc/redeemednet/site-origin.pub \
  --max-conns 64 --io-timeout-secs 5
```

Hardened generic systemd unit templates are provided in [deploy/systemd/rnet-site-origin.service](deploy/systemd/rnet-site-origin.service) and [deploy/systemd/rnet-site-gateway.service](deploy/systemd/rnet-site-gateway.service) (using `User=rnet`, `/srv/example-site`, `ProtectSystem=strict`, `ProtectKernel*`, `RestrictNamespaces`, `MemoryDenyWriteExecute`, and `UMask=0077`).

### Standing 7-Layer Dynamic HTTP/1.1 Reverse Proxy (`rnet-proxy-origin` + `rnet-proxy-gateway`)

Proxy dynamic APIs and HMAC-signed webhooks across all 7 layers of RedeemedNet with SSRF-locked loopback upstreams (`127.0.0.1:<port>`), wall-clock `TcpDeadlineReader` + `TcpDeadlineWriter` Slowloris/slow-read immunity, exact raw body preservation, and incremental BLAKE3 Merkle response verification:

```bash
# 1. Generate persistent owner-only identities
cargo run --release -p rnet-stack --bin rnet-proxy-origin -- \
  --keygen --identity-key /etc/redeemednet/proxy-origin.key --pub-out /etc/redeemednet/proxy-origin.pub --as-id 64517 --jurisdiction US
cargo run --release -p rnet-stack --bin rnet-proxy-gateway -- \
  --keygen --identity-key /etc/redeemednet/proxy-gateway.key --pub-out /etc/redeemednet/proxy-gateway.pub --as-id 64516 --jurisdiction US

# 2. Launch Origin forwarding to loopback backend (e.g. 127.0.0.1:8080)
cargo run --release -p rnet-stack --bin rnet-proxy-origin -- \
  --upstream-http 127.0.0.1:8080 --bind-ip 198.51.100.20 --peer-ip 192.0.2.10 \
  --l2-port 19048 --peer-l2-port 19049 --newnet-port 19050 --peer-newnet-port 19051 \
  --site-domains api.example.com,api.example.rnet --allowed-hosts api.example.com,api.example.rnet,127.0.0.1 \
  --identity-key /etc/redeemednet/proxy-origin.key --peer-pub /etc/redeemednet/proxy-gateway.pub

# 3. Launch hardened reverse-proxy Gateway (e.g. listening on 127.0.0.1:19082)
cargo run --release -p rnet-stack --bin rnet-proxy-gateway -- \
  --http-bind 127.0.0.1:19082 --bind-ip 192.0.2.10 --peer-ip 198.51.100.20 \
  --l2-port 19049 --peer-l2-port 19048 --newnet-port 19051 --peer-newnet-port 19050 \
  --site-domains api.example.com,api.example.rnet --allowed-hosts api.example.com,api.example.rnet,127.0.0.1 \
  --identity-key /etc/redeemednet/proxy-gateway.key --peer-pub /etc/redeemednet/proxy-origin.pub
```

### Standing 7-Layer Zero-RAM Multi-GB Range Streaming (`rnet-stream-origin` + `rnet-stream-gateway`)

Stream multi-gigabyte release artifacts with resumable RFC 9110 `Range`/`206`/`416`/`304`/`HEAD` support and constant ~256 KiB RAM per active stream—verifying every 256 KiB BLAKE3 Merkle chunk BEFORE writing a single byte to the client socket:

```bash
# 1. Generate persistent owner-only identities
cargo run --release -p rnet-stack --bin rnet-stream-origin -- \
  --keygen --identity-key /etc/redeemednet/stream-origin.key --pub-out /etc/redeemednet/stream-origin.pub --as-id 64519 --jurisdiction US
cargo run --release -p rnet-stack --bin rnet-stream-gateway -- \
  --keygen --identity-key /etc/redeemednet/stream-gateway.key --pub-out /etc/redeemednet/stream-gateway.pub --as-id 64518 --jurisdiction US

# 2. Launch Origin indexing /srv/example-downloads with constant 256 KiB RAM
cargo run --release -p rnet-stack --bin rnet-stream-origin -- \
  --stream-dir /srv/example-downloads --bind-ip 198.51.100.20 --peer-ip 192.0.2.10 \
  --l2-port 19052 --peer-l2-port 19053 --newnet-port 19054 --peer-newnet-port 19055 \
  --site-domains downloads.example.com,downloads.example.rnet \
  --identity-key /etc/redeemednet/stream-origin.key --peer-pub /etc/redeemednet/stream-gateway.pub

# 3. Launch zero-RAM streaming Gateway (e.g. listening on 127.0.0.1:19083)
cargo run --release -p rnet-stack --bin rnet-stream-gateway -- \
  --http-bind 127.0.0.1:19083 --bind-ip 192.0.2.10 --peer-ip 198.51.100.20 \
  --l2-port 19053 --peer-l2-port 19052 --newnet-port 19055 --peer-newnet-port 19054 \
  --site-domains downloads.example.com,downloads.example.rnet \
  --allowed-hosts downloads.example.com,downloads.example.rnet,127.0.0.1 \
  --identity-key /etc/redeemednet/stream-gateway.key --peer-pub /etc/redeemednet/stream-origin.pub
```

Hardened systemd templates for both pairs live in [deploy/systemd/](deploy/systemd/) (`rnet-proxy-{origin,gateway}.service`, `rnet-stream-{origin,gateway}.service`, enforcing `--denied-path-prefixes /admin` and default-stripping `X-Admin-Token` on `rnet-proxy`).

### OS-Level `.rnet` Split-DNS (`rnet-dnsd`)

Resolve sovereign `.rnet` domains natively from any OS browser or CLI (`curl`, `dig`, `Resolve-DnsName`) over the full cryptographic `rnet-name` pipeline (blinded AEAD DHT + 256-bit SMT + 2/3 witness-quorum STHs) while leaving all normal Internet DNS 100% untouched (`RCODE 5 REFUSED` for any non-`.rnet` query):

```bash
# 1. Generate persistent owner-only (0600 / icacls) zone & witness keys
cargo run --release -p rnet-name --bin rnet-dnsd -- --keygen-dir /etc/redeemednet/dns-keys

# 2. Write a zone file (<= 64 KiB, <= 256 entries): "<name.rnet> <ip> <port> <as_id>"
cat <<'EOF' > /etc/redeemednet/rnet.zone
example.rnet 192.0.2.10 19080 64512
api.example.rnet 198.51.100.20 443 64513
EOF

# 3. Run the loopback-locked sovereign resolver (explicit --enable-legacy-dns opt-in required)
cargo run --release -p rnet-name --bin rnet-dnsd -- \
  --zone-file /etc/redeemednet/rnet.zone --key-dir /etc/redeemednet/dns-keys \
  --bind 127.0.0.1:19053 --enable-legacy-dns
```

Wire OS split-DNS strictly for `.rnet` only:
- **Linux (`systemd-resolved`):** Bind a dedicated dummy link (`rnet0`) and route only `~rnet` to `127.0.0.1:19053` (systemd template in [deploy/systemd/rnet-dnsd.service](deploy/systemd/rnet-dnsd.service)):
  ```bash
  sudo ip link add rnet0 type dummy && sudo ip link set rnet0 up
  sudo resolvectl dns rnet0 127.0.0.1:19053 && sudo resolvectl domain rnet0 '~rnet'
  dig @127.0.0.1 -p 19053 TXT example.rnet +short   # v=rnet1 ... smt=verified
  ```
- **Windows (NRPT — elevated PowerShell):** Run `rnet-dnsd.exe` on `--bind 127.0.0.1:53`, then register a `.rnet`-only Name Resolution Policy Table rule:
  ```powershell
  Add-DnsClientNrptRule -Namespace ".rnet" -NameServers "127.0.0.1"
  Resolve-DnsName -Name example.rnet
  ```
- **macOS (`/etc/resolver/rnet`):**
  ```bash
  sudo mkdir -p /etc/resolver
  printf 'nameserver 127.0.0.1\nport 19053\n' | sudo tee /etc/resolver/rnet
  ```

---

## Documentation

- **Protocol & Architecture Specification:** [docs/SPEC.md](docs/SPEC.md) — wire magic bytes, framing rules, cryptographic domain separation, dual-backend ABI discipline, and cross-layer trait contracts.
- **Adversarial Security Audit Report:** [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) — all **43/43** passing security gates, all **49/49** adversarial findings caught and remediated with 1:1 proof tests, and the live Windows <-> Linux wire proof transcript.
