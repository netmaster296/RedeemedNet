# RedeemedNet Protocol & Systems Architecture Specification (`v1.0`)

> **Clean-room Rust + x86_64 ASM full-stack networking suite replacing every legacy Internet layer (L2 Ethernet/ARP/STP, L3 IP/BGP/NAT, L5.5 DNS/WebPKI, L7 HTTP/Cookies) and linking end-to-end with `netmaster296/newnet` (L4/L5) and `RedeemedAegis` (L7 Edge Cloud).**

---

## 1. Layer Replacement Map & Acyclic Crate DAG

| Layer | Legacy Protocol Replaced | RedeemedNet Crate | Wire Magic | Core Mechanism |
| :--- | :--- | :--- | :---: | :--- |
| **L0 (Kernels)** | Unaccelerated scalar loops | `rnet-asm` | — | Dual-backend x86_64 ASM (AVX2, SSE4.2, M127 MUL/ADC, CT-eq, `rep stosb`, `lfence;rdtsc`) + lock-free SPSC packet ring |
| **L1 (Core)** | Ad-hoc parsing & raw keys | `rnet-core` | `RNAR` | `RnetIdentity` (Ed25519+X25519), bounded BE `WireReader`/`WireWriter`, `ForwardSecretRatchet`, `ReplayWindow256`, `CookieEngine`, cross-layer traits |
| **L2 (Link)** | Ethernet / ARP / STP | `rnet-l2` | `RNL2` | Mutually authenticated `NodeId` neighbor discovery, stateless cookies, directional AEAD link frames, loop-free DAG/hop-limit switching |
| **L3 (Network)** | IPv4/IPv6 / BGP / NAT | `rnet-l3` | `RNL3` | SCION-style cryptographically chained Path Construction Beacons (PCBs), per-AS MAC Hop Fields (HFs), endpoint geofencing (`JurisdictionTag`) |
| **L4/L5 (Session)** | TCP / UDP / TLS | `newnet` | `NEW1` | Identity-separated Noise_IK + BBRv1 congestion control + RFC 9002 loss recovery + `NEWNET-CERT1` / `NEWNET-HAND1` |
| **L5.5 (Naming)** | DNS / WebPKI / CAs | `rnet-name` | `RNNM` | Blinded Kademlia DHT (XOR-metric AVX2), AEAD-boxed records, Sparse Merkle Tree (SMT) + witness quorum anti-equivocation, opt-in hardened `:53` bridge |
| **L7 (App)** | HTTP / Cookies / Bearer Tokens | `rnet-app` | `RNAP` | Cryptographically attenuated capability tokens bound to `(holder, audience, session)`, incremental BLAKE3 Merkle chunked objects & RPC |
| **Stack / Edge** | Legacy OS socket glue | `rnet-stack` + `RedeemedAegis` | `RNST` | End-to-end composition of L2 -> L3 -> `newnet` -> L5.5 -> L7 + `RedeemedAegis` edge bridge + live Windows <-> Linux runner |

### Strict Acyclic Dependency DAG

```text
rnet-asm  (0 external deps; dual-backend ASM / pure-safe forbid(unsafe_code))
   │
   ▼
rnet-core (#![forbid(unsafe_code)]; depends on rnet-asm, newnet, Dalek/AEAD/HKDF/HMAC/SHA2)
   ├──► rnet-l2   (#![forbid(unsafe_code)])
   ├──► rnet-l3   (#![forbid(unsafe_code)])
   ├──► rnet-name (#![forbid(unsafe_code)])
   ├──► rnet-app  (#![forbid(unsafe_code)])
   │
   └────────────────────┬────────────────────┘
                        ▼
                   rnet-stack (#![forbid(unsafe_code)]; wires all layers + newnet + RedeemedAegis)
```

No sibling layer crate (`rnet-l2`, `rnet-l3`, `rnet-name`, `rnet-app`) depends on another sibling crate. All inter-layer integration occurs through `rnet_core::traits` inside `rnet-stack`.

---

## 2. Canonical Wire Magic Bytes & Bounded Binary Framing

All multi-byte integers and typed identifiers on the wire use **big-endian (network byte order)**.

| Constant (`rnet_core::magic`) | ASCII / Bytes | Hex | Layer / Container |
| :--- | :--- | :--- | :--- |
| `MAGIC_L2` | `RNL2` | `52 4E 4C 32` | L2 authenticated link handshake, cookie, and data frames |
| `MAGIC_L3` | `RNL3` | `52 4E 4C 33` | L3 SCION-style path-routed packets and chained PCBs |
| `MAGIC_L4_NEWNET` | `NEW1` | `4E 45 57 31` | L4/L5 `newnet` Wire v2 transport frames |
| `MAGIC_NAME` | `RNNM` | `52 4E 4E 4D` | L5.5 blinded DHT RPCs, signed records, and SMT/STH proofs |
| `MAGIC_APP` | `RNAP` | `52 4E 41 50` | L7 capability envelopes, RPC calls, and BLAKE3 Merkle chunks |
| `MAGIC_STACK` | `RNST` | `52 4E 53 54` | Unified `rnet-stack` outer UDP multiplexing envelope |
| `MAGIC_AT_REST` | `RNAR` | `52 4E 41 52` | Encrypted-at-rest storage blob (`salt || nonce || AEAD`) |

`PROTOCOL_VERSION = 1` (`0x01`) immediately follows the 4-byte magic in every RedeemedNet frame header.

### Common Wire Parsing Invariants (`rnet_core::wire`)

1. **Pre-Allocation Bounds:** Every variable-length prefix (`u8`, `u16`, `u32`) is checked against BOTH `len <= caller_max_bound` AND `len <= reader.remaining()` BEFORE slicing or allocating. Hostile `u32::MAX` length prefixes fail in $O(1)$ time with zero heap allocation.
2. **Zero-Panic Policy:** Zero `.unwrap()`, `.expect()`, unchecked slice indexing, or unchecked integer arithmetic on untrusted wire bytes.
3. **Strict End-of-Frame:** Callers MUST invoke `WireReader::finish()` on self-delimited messages to reject trailing-byte smuggling (`WireError::TrailingBytes`).
4. **Canonical Typed IDs (`rnet_core::types`):**
   - `NodeId`: 32 bytes (`SHA-256("rnet-v1:core:node-id\0" || ed25519_pub)`), printed as `rn1-<64-lower-hex>`.
   - `AsId`: `u32` big-endian.
   - `LinkId`: `u64` big-endian.
   - `InterfaceId`: `u16` big-endian (`0` = local host termination).
   - `Epoch`: `u64` big-endian.
   - `JurisdictionTag`: `u16` big-endian (ISO-3166 numeric or ISD policy code, e.g., `US = 840`, `CH = 756`, `EU_BLOC = 901`).

---

## 3. Cryptographic Suites & Domain Separation

### 3.1 Domain Separation Convention

Every HKDF expansion, HMAC, Ed25519 signature, BLAKE3 derivation, and M127 pad MUST carry a unique versioned ASCII tag of the form:

```text
rnet-v1:<layer>:<purpose>
```

Defined core tags:
- `rnet-v1:core:node-id` — `NodeId` derivation from Ed25519 verifying key
- `rnet-v1:core:id-salt`, `rnet-v1:core:ed25519`, `rnet-v1:core:x25519` — master secret splitting
- `rnet-v1:core:sig` — length-prefixed Ed25519 signature preimage (`verify_strict` mandatory)
- `rnet-v1:core:kdf` — length-prefixed HKDF-SHA256 expansion envelope
- `rnet-v1:core:hmac` — length-prefixed multi-part HMAC-SHA256 envelope
- `rnet-v1:core:ratchet-tx`, `rnet-v1:core:ratchet-rx`, `rnet-v1:core:ratchet-chain`, `rnet-v1:core:ratchet-epoch` — directional forward-secret chain
- `rnet-v1:core:cookie-cur`, `rnet-v1:core:cookie-prev`, `rnet-v1:core:cookie-pad`, `rnet-v1:core:cookie-rotate` — stateless cookie keys & per-context OTP

Layer crates define their own disjoint tags (e.g., `rnet-v1:l2:cookie`, `rnet-v1:l3:pcb`, `rnet-v1:l3:hf-mac`, `rnet-v1:name:blind-key`, `rnet-v1:app:cap-sig`, `rnet-v1:app:merkle-leaf`, `rnet-v1:app:merkle-node`).

### 3.2 Identity & `newnet` Interop (`rnet_core::identity`)

- **Keys:** Every node holds an `RnetIdentity` pairing an `Ed25519` signing key and an `X25519` static Diffie-Hellman key.
- **Production vs Test Construction:** Production code MUST use `RnetIdentity::generate()` (`OsRng`) or `RnetIdentity::load_keyfile()`. `RnetIdentity::from_seed(u64)` is strictly for deterministic tests.
- **Exact `newnet` Key Binding:** `to_newnet_identity()` / `from_newnet_identity()` preserve the exact Ed25519 + X25519 key material inside `newnet::identity::Identity`, allowing `NEWNET-CERT1` certificates, `NEWNET-HAND1` key rotations, and `nn1-<hex(SHA256(ed_pub)[..16])>` RedeemedAegis compatibility without maintaining separate identities.
- **RFC 7748 Contributory Check:** `diffie_hellman()` rejects all-zero low-order shared secrets in constant time (`ct_eq_32`).
- **Keyfile Security (`rnet-identity-v1`):** Created atomically with `create_new(true)` (`0o600` on Unix; `icacls /inheritance:r /grant:r <DOMAIN>\<USER>:F` on Windows). Unix `load_keyfile()` fails closed on `mode & 0o077 != 0`. All secret buffers and structs scrub RAM on `Drop` via `rnet_asm::secure_zero` and print `[REDACTED]` in `Debug`.

### 3.3 Transport AEAD, Nonces, Anti-Replay & Forward-Secret Ratchet (`rnet_core::crypto`, `replay`)

- **Cipher:** `ChaCha20-Poly1305` (RFC 8439) with mandatory full-header AAD binding.
- **Nonce Construction:** 96-bit big-endian `direction_tag: u32 || counter: u64`, where initiator (`0x0000_0001`) and responder (`0x0000_0002`) also use completely distinct HKDF-derived directional chains (`tx != rx`).
- **No Counter Wrap:** `ForwardSecretRatchet` returns `CoreError::NonceExhausted` before `u64::MAX` can wrap to `0`.
- **One-Way HKDF Epoch Ratchet:** Rotates every `rotate_every` packets (default `1_000`). No static root key is retained after handshake; retired chain and epoch keys are immediately scrubbed via `secure_zero`. At most **1** immediately preceding RX grace epoch key is kept for in-flight UDP reordering; forward jumps on unauthenticated packets are capped at `MAX_EPOCH_SKIP = 8` and NEVER mutate epoch or replay state until AEAD verification succeeds.
- **Two-Phase Anti-Replay (`ReplayWindow256`):**
  1. `check(seq)` runs read-only BEFORE AEAD decryption.
  2. `accept(seq)` runs ONLY AFTER AEAD decryption succeeds.

### 3.4 Stateless Anti-Amplification Cookies (`rnet_core::cookie`)

- **Probe Floor:** `MIN_INIT_PROBE_LEN = 148` bytes; unauthenticated shorter probes are silently dropped.
- **Amplification Bound:** `verify_anti_amplification(probe_len, reply_len)` requires `reply_len * 3 <= probe_len` (`<= 0.33x`).
- **Token (`24 bytes`):** `epoch: u64 || wc_m127_tag: [u8; 16]`, where the 16-byte Wegman-Carter $\mathbb{F}_{2^{127}-1}$ tag is masked by a fresh per-`(domain, epoch, peer_context)` HMAC-SHA256 one-time pad and verified via `rnet_asm::ct_eq_16`.
- **Epoch Rotation:** Maintains distinct `current_key` and `previous_key` (1-epoch grace window), scrubbing retired keys on rotation and drop.

### 3.5 At-Rest Encryption (`RNAR`)

```text
"RNAR" (4B) || version: 1 (1B) || salt: CSPRNG (16B) || nonce: CSPRNG (12B) || ChaCha20Poly1305(derived_key, nonce, AAD = header || len(aad) || aad, plaintext)
```

---

## 4. Dual-Backend x86_64 Assembly Discipline (`rnet-asm`)

- **Feature Gating:** `default = ["asm-accel"]`; disabling default features enables `#![cfg_attr(not(feature = "asm-accel"), forbid(unsafe_code))]` across `rnet-asm` (all other 6 workspace crates enforce `#![forbid(unsafe_code)]` unconditionally).
- **ABI Contract (Win64 MSVC + Linux x86_64 GNU):**
  - Vector instructions use ONLY volatile `ymm0..ymm4` / `xmm0..xmm4` (never touching Win64 callee-saved `xmm6..xmm15`).
  - Every AVX2 block executes `vzeroupper` before exit.
  - Every AVX2/SSE4.2 dispatch is guarded by runtime `std::arch::is_x86_feature_detected!`.
  - Cycle timing uses baseline SSE2 `lfence; rdtsc` only (no unguarded `rdtscp`/AVX-512).
  - Every vector or overlapping load proves `offset + width <= slice.len()`; scalar tails prevent any OOB read.
- **Kernels Exported:**
  1. `m127_mul` / `wc_mac_m127` (+ `*_scalar`): register-resident $\mathbb{F}_{2^{127}-1}$ field multiplier & Wegman-Carter MAC with branchless canonical reduction.
  2. `crc32c` (+ `crc32c_scalar`): SSE4.2 hardware Castagnoli CRC32C (`crc32 r64, r64` + byte tail).
  3. `ct_eq_16`, `ct_eq_32` (+ `*_scalar`), `ct_eq_slice`: branchless constant-time equality (`xor`/`or`/`test`/`sete` in ASM; `black_box`-guarded accumulator in scalar).
  4. `secure_zero`: `cld; rep stosb` (opaque memory write) + `compiler_fence(SeqCst)` in ASM; `black_box` zero-fill + `compiler_fence(SeqCst)` in pure-safe fallback.
  5. `rdtsc_serialized`: serialized `lfence; rdtsc` cycle counter.
  6. `xor_distance_32`, `xor_slice`, `common_prefix_len_32` (+ `*_scalar`), `kademlia_bucket_index`, `prefix_bit_32`, `xor_distance_cmp`, `lpm_match_batch_32`: AVX2 256-bit Kademlia DHT & LPM trie primitives.
  7. `SpscPacketRing::bounded`: 100% pure-safe, bounded, cache-line-padded lock-free SPSC packet ring (`Acquire`/`Release` ordering, statically `Send + !Sync` producer/consumer handles, scrubs all slots on `Drop`).

---

## 5. Cross-Layer Composition & Trait Contracts (`rnet_core::traits`)

```text
[AppService (rnet-app)]            <-- capability tokens + BLAKE3 Merkle objects
          │  AppRequest / AppResponse
          ▼
[NameResolver (rnet-name)]         <-- blinded DHT + SMT -> ResolvedRecord (NodeId, AsId, keys)
          │
          ▼
[SessionTransport (newnet)]        <-- Noise_IK + BBRv1 streams (NEW1 / NEWNET-CERT1)
          │  SessionDatagram
          ▼
[PathNetworkLayer (rnet-l3)]       <-- SCION PCBs + Hop Fields + PathPolicy geofencing (RNL3)
          │  PathPacket
          ▼
[LinkLayer (rnet-l2)]              <-- authenticated neighbor links + loop-free DAG (RNL2)
          │  LinkFrame
          ▼
[UnderlayCarrier]                  <-- In-memory bus OR live UDP socket (Win 192.0.2.10 <-> Linux 198.51.100.20)
```

---

## 6. Per-Layer Wire Framing Blueprint (For Layer Engineers)

### 6.1 L2 (`rnet-l2`, `RNL2`)
- Header: `"RNL2" (4B) || ver:1 (1B) || ftype (1B) || flags (1B) || hop_limit (1B) || link_id (8B) || seq (8B) || payload_len (2B)` (`26 bytes`, full header bound as AEAD AAD).
- Handshake: `Probe (>= 148B)` -> `CookieReply (<= 40B, CookieEngine)` -> mutually authenticated `NodeId = H(Ed25519_pk)` key exchange -> `ForwardSecretRatchet` directional link cipher.
- Hard caps on neighbor and pending tables; authenticated peers immune to unauth eviction; strict `hop_limit` decrement + loop-free DAG forwarding.

### 6.2 L3 (`rnet-l3`, `RNL3`)
- Header: `"RNL3" (4B) || ver:1 (1B) || ptype (1B) || hop_count (1B) || curr_hf (1B) || src_as (4B) || dst_as (4B) || src_node (32B) || dst_node (32B) || flags (2B) || payload_len (4B) || [HopField * hop_count]`.
- Each Hop Field (`HF`) carries `(as_id, ingress_if, egress_if, jurisdiction_tag, expiry_ts, mac_16B)` where `mac_16B` chains `prev_hf_mac` using the AS's secret key (`"rnet-v1:l3:hf-mac"`), defeating truncation, forging, splicing, and jurisdiction tampering.
- PCBs carry chained Ed25519 AS signatures verified against trusted AS keys before entering bounded path caches.

### 6.3 L5.5 (`rnet-name`, `RNNM`)
- Blinded storage key: `H("rnet-v1:name:blind-key", zone_salt || canonical_label)`.
- Record box encrypted via ChaCha20-Poly1305 under label-derived key with `(storage_key, version)` AAD; inner record signed by Zone Ed25519 key over `(label_hash, record_bytes, monotonic_version, inception, expiration)`.
- Anti-equivocation: Zone commits all labels to a Sparse Merkle Tree (SMT) whose Signed Tree Head (STH) is cosigned by a quorum of independent witnesses.
- Legacy `:53` UDP/DoH bridge is **disabled by default**, enforces strict RFC 1035 bounds (no compression loops/OOB pointers), and caps UDP responses (`TC=1`).

### 6.4 L7 (`rnet-app`, `RNAP`)
- Header: `"RNAP" (4B) || ver:1 (1B) || msg_type (1B) || flags (2B) || stream_id (8B) || body_len (4B)` (strictly capped before allocation).
- Capability Tokens: Root token issued by authority Ed25519 key + chained attenuation caveats allowing strictly monotonic narrowing (subset actions/path, earlier expiry, bound `holder_node`, `audience_node`, and session channel binding).
- Bulk Object Transfer: Domain-separated BLAKE3 Merkle tree (`0x00` leaf flag + chunk index + data; `0x01` internal node flag; root binds total byte length), verified incrementally per chunk before delivery.

### 6.5 Live 2-Machine Testbed Profile (`rnet-stack`)
- **Windows Host:** e.g., `192.0.2.10` (`x86_64-pc-windows-msvc`, Ryzen 9 7900X, AVX2/SSE4.2).
- **Linux Host:** e.g., `user@198.51.100.20` (`x86_64-unknown-linux-gnu`, Ubuntu 24.04 Linux x86_64, Ryzen 9 3900X, AVX2/SSE4.2, NO AVX-512).
- **Designated Free Test Ports:** `19000–19100` (UDP/TCP) — isolated from existing host services (`:80`, `:443`, etc.).
