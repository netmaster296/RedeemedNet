# RedeemedNet Adversarial Security Audit Report

> **Clean-room line-by-line cryptographic, assembly ABI, wire-parsing, and protocol red-team audit of the 7-crate RedeemedNet workspace (`rnet-asm`, `rnet-core`, `rnet-l2`, `rnet-l3`, `rnet-name`, `rnet-app`, `rnet-stack`), calibrated to the security bar established in `RedeemedAegis/docs/SECURITY_AUDIT.md`.**

---

## Executive Summary

Every crate in **RedeemedNet** was audited independently against a **43-gate Adversarial Security Contract (`v1.0`)** spanning assembly ABI/constant-time verification (`-O3` release `.s` disassembly), cryptographic domain separation, wire-parser DoS bounds, keyfile ACL/TOCTOU safety, forwarding/routing spoofing, blinded DHT/SMT anti-equivocation, capability attenuation, and live cross-machine mutual authentication.

During adversarial code review, exploit authoring, and live cross-host staging across Passes 1, 2, 2A, 2B, 4A, and 4B (all 7 workspace crates, the standing static-site origin & gateway daemons, and live Windows <-> Linux cross-host execution), independent red-team auditors (`redteam` + `redteam-2`) uncovered **33 concrete security findings**:

| Severity | Found | Remediated & Re-Audited | Open |
| :--- | :---: | :---: | :---: |
| **CRITICAL** | 3 | 3 | 0 |
| **HIGH** | 18 | 18 | 0 |
| **MEDIUM** | 10 | 10 | 0 |
| **LOW** | 2 | 2 | 0 |
| **Total** | **33** | **33** | **0** |

- **All 43 of 43 Security Contract Gates PASS** (`SEC-ALL-01..04`, `SEC-ASM-01..07`, `SEC-CORE-01..07`, `SEC-L2-01..06`, `SEC-L3-01..06`, `SEC-NAME-01..05`, `SEC-APP-01..04`, `SEC-STACK-01..04`).
- **All 33 of 33 adversarial findings** (24 core/stack + 9 Wave 4 site origin & HTTP/1.1 gateway findings `FINDING-W4-1..9`) have been remediated in code, locked down with named automated exploit/proof tests, and independently re-audited clean.
- **76/76 workspace tests pass with 0 warnings** (`RUSTFLAGS="-D warnings"`) across **default (`asm-accel`)**, **`--no-default-features` (`forbid(unsafe_code)`)**, and **`--release` (`-O3`, thin LTO)** on **BOTH** Windows x64 MSVC (`rustc 1.99.0`) and Linux x86_64 GNU (`rustc 1.101.0`), plus verified live end-to-end across Windows (`192.0.2.10`) <-> Linux (`198.51.100.20`) over real LAN UDP sockets ([Section 4](#4-phase-2b-live-2-machine-wire-audit--final-metrics) & [Section 5](#5-wave-4-static-site-origin--hardened-http11-gateway-audit-pass-4a--4b)).

---

## 1. Security Contract Gate Matrix (43 Pass/Fail Gates)

### 1.1 Global Gates (`SEC-ALL-01..04`)

| Gate ID | Requirement | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **`SEC-ALL-01`** | Dual-backend green build (`default` + `--no-default-features` + `--release`, 0 warnings) on Win64 MSVC & Linux x86_64 GNU | **PASS** | **76/76 tests, 0 warnings** (`RUSTFLAGS="-D warnings"`) across `default`, `--no-default-features`, and `--release` on BOTH Win64 MSVC (`rustc 1.99.0`) and Linux x86_64 GNU (`rustc 1.101.0`) |
| **`SEC-ALL-02`** | Zero `unsafe` outside `rnet-asm`; `rnet-asm` enforces `#![cfg_attr(not(feature = "asm-accel"), forbid(unsafe_code))]` | **PASS** | `#![forbid(unsafe_code)]` enforced at crate root of all 6 non-ASM crates, all binaries (`rnet-live`, `rnet-site-origin`, `rnet-site-gateway`), and `rnet-asm` under `--no-default-features` |
| **`SEC-ALL-03`** | Fail-closed defaults & non-oracle untrusted wire errors (no topology/key/signature/rule leaks) | **PASS** | Opaque wire error codes (`L2Error`/`L3Error`/`WireRpcErrorCode`/uniform `403 access denied`/non-oracle `AegisAppBridge` & `http_ingress` responses), redacted `Debug` |
| **`SEC-ALL-04`** | 1:1 automated exploit/proof test (or `-O3` disassembly check) for every gate | **PASS (43/43)** | 76 automated security proof tests + `-O3` `.s` disassembly verification + live Windows <-> Linux wire & static-site staging runs |

### 1.2 `rnet-asm` Gates (`SEC-ASM-01..07`) — **SIGNED OFF (6/6 tests, Win64 + Linux GNU)**

| Gate ID | Requirement | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **`SEC-ASM-01`** | Win64 MSVC & Linux SysV ABI safety (`ymm0..ymm5`/`xmm0..xmm5` only; zero `xmm6..15`; exact clobbers/options; `cld`) | **PASS** | `-O3` `.s` disassembly confirmed 0 `xmm6..15`/`ymm6..15` instructions; verified live on Win64 MSVC (`rustc 1.99.0`) and Linux GNU (`rustc 1.101.0`) |
| **`SEC-ASM-02`** | Bounds-safe SIMD & overlapping loads (`offset + width <= len`); scalar tails | **PASS** | `sec_asm_02_crc32c_and_avx2_xor_slice_bounds_and_parity`, `sec_asm_07_m127_mul_and_wc_mac_edge_and_random_parity` (`0..=129`, unaligned `&buf[1..n]`, guard bytes) |
| **`SEC-ASM-03`** | Runtime `is_x86_feature_detected!` guards for AVX2/SSE4.2; baseline SSE2 `lfence; rdtsc` only | **PASS** | Verified on Ryzen 9 7900X & Ryzen 9 3900X (no AVX-512) + `--no-default-features` parity |
| **`SEC-ASM-04`** | `vzeroupper` emitted on all AVX2 exit paths | **PASS** | Confirmed in `-O3` compiled `.s` for `xor_distance_32`, `xor_slice`, `common_prefix_len_32` |
| **`SEC-ASM-05`** | Strictly branchless constant-time `ct_eq_16`, `ct_eq_32`, `ct_eq_slice` (ASM & scalar) | **PASS** | `sec_asm_05_ct_eq_single_bit_flips_every_offset` + `-O3` `.s` disassembly verified zero secret-dependent branches |
| **`SEC-ASM-06`** | Non-elidable `secure_zero` (`cld; rep stosb` + `SeqCst` / `black_box` + `SeqCst`) | **PASS** | `sec_asm_06_secure_zero_all_lengths_and_rdtsc_monotonic` + `-O3` `.s` confirmed `#MEMBARRIER` + `RingInner::drop` `black_box` (`[FINDING-ASM-1]`) |
| **`SEC-ASM-07`** | Exported scalar ref parity (edge + random) & bounded `Acquire`/`Release` SPSC ring soundness | **PASS** | `sec_asm_07_m127_mul_and_wc_mac_edge_and_random_parity`, `sec_asm_07_avx2_xor_distance_prefix_bitscan_kademlia_and_lpm`, `sec_asm_07_spsc_packet_ring_bounded_lockfree_multithread` |

### 1.3 `rnet-core` Gates (`SEC-CORE-01..07`) — **SIGNED OFF (6/6 tests, Win64 + Linux GNU)**

| Gate ID | Requirement | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **`SEC-CORE-01`** | Unique versioned domain separation (`"rnet-v1:<layer>:<purpose>"`) & non-reused M127 OTP pads | **PASS** | `sec_core_01_domain_separation_and_node_id` |
| **`SEC-CORE-02`** | Directional keys (`tx != rx`), monotonic u64 nonces (no wrap), one-way HKDF ratchet (no root key, <=1 grace), CSPRNG at-rest `RNAR` | **PASS** | `sec_core_02_03_07_forward_secret_ratchet_aad_replay_and_at_rest`, `crypto::tests::sec_core_02_ratchet_hard_fails_before_u64_max_wrap` |
| **`SEC-CORE-03`** | Full unencrypted header AAD binding; 1-bit flip fails with zero state mutation | **PASS** | `sec_core_02_03_07_forward_secret_ratchet_aad_replay_and_at_rest` |
| **`SEC-CORE-04`** | Bounded zero-panic `WireReader`/`WireWriter` (pre-alloc checks, `finish()`, fuzz corpus) | **PASS** | `sec_core_04_bounded_zero_panic_wire_reader_writer` (truncated prefixes, trailing bytes, `u32::MAX`, 500-case fuzz corpus) |
| **`SEC-CORE-05`** | Atomic owner-only keyfiles (`0600` Unix / pre-write `icacls` Windows), fd-checked load, redacted `Debug` | **PASS** | `sec_core_05_06_identity_newnet_binding_redaction_and_keyfile_acls` (`[FINDING-CORE-1]`, `[FINDING-CORE-2]`) |
| **`SEC-CORE-06`** | `Drop` `secure_zero` across identities, `SecretBytes`, ratchets, cookies & error paths | **PASS** | `sec_core_05_06_identity_newnet_binding_redaction_and_keyfile_acls` + verified `zeroize` in `Cargo.lock` |
| **`SEC-CORE-07`** | Two-phase `ReplayWindow256` (pre-AEAD `check`, post-AEAD `accept`) & rotating `CookieEngine` (`ct_eq_16`, `u64::MAX` fail-closed) | **PASS** | `sec_core_07_replay_window_256_and_stateless_cookie_engine` (`[FINDING-CORE-3]`) |

### 1.4 `rnet-l2` Gates (`SEC-L2-01..06`) — **SIGNED OFF (10/10 tests)**

| Gate ID | Requirement | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **`SEC-L2-01`** | Identity/ARP spoofing immunity (`NodeId == H(Ed25519_pk)`, strict uRPF on `FLAG_SWITCHED`, `allowed_peers` on handshakes & LSAs) | **PASS** | `tests/security_contract.rs::sec_l2_01` (incl. Attacks 1e/1f & `iface` collision, `[FINDING-L2-1..3]`) |
| **`SEC-L2-02`** | Neighbor/pending table exhaustion immunity (stateless cookie first, `MAX_NEIGHBORS`/`MAX_PENDING`, flood shielding) | **PASS** | `tests/security_contract.rs::sec_l2_02` (10x flood leaves table bounded & legitimate peer intact) |
| **`SEC-L2-03`** | Broadcast/reflection amplification immunity (`< 148B` -> 0B, `42B` cookie = `0.28x`, `NodeId::ZERO` forbidden) | **PASS** | `tests/security_contract.rs::sec_l2_03` |
| **`SEC-L2-04`** | Frame replay, reflection, reordering & forward-secret ratchet immunity | **PASS** | `tests/security_contract.rs::sec_l2_04` |
| **`SEC-L2-05`** | Forwarding loop immunity (bidirectional confirmed LSAs, Dijkstra ECMP DAG, split-horizon, `hop_limit` hard-drop at 0) | **PASS** | `tests/security_contract.rs::sec_l2_05` |
| **`SEC-L2-06`** | Link MITM & 1-bit tamper immunity (Quad-DH + Ed25519 transcript auth, 26B header AAD, zero plaintext downgrade) | **PASS** | `tests/security_contract.rs::sec_l2_06` (+ `UdpUnderlay` live socket test) |

### 1.5 `rnet-l3` Gates (`SEC-L3-01..06`) — **SIGNED OFF (10/10 tests)**

| Gate ID | Requirement | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **`SEC-L3-01`** | Beacon/BGP prefix & path hijacking immunity (chained Ed25519 PCBs, `prev_sig_hash`, `next_as`, `AsTrustStore` prefix auth, expiry/cycles) | **PASS** | `tests/security_gates.rs::sec_l3_01` |
| **`SEC-L3-02`** | Hop Field MAC forgery, truncation, splicing & multi-egress OTP uniqueness (`wc_mac_m127` + full-field HMAC OTP) | **PASS** | `tests/security_gates.rs::sec_l3_02`, `trust::tests::sec_core_01_hf_otp_pad_unique_across_multi_egress_fanout` (`[FINDING-L3-1]`) |
| **`SEC-L3-03`** | Source `(AsId, NodeId)` spoofing immunity (Ed25519 signature over header/hops/payload + mandatory `AsHostCert` + ingress check) | **PASS** | `tests/security_gates.rs::sec_l3_03` |
| **`SEC-L3-04`** | Routing loop immunity (acyclic hops, monotonic `curr_hf`, ingress verification defeating backward pointer reset) | **PASS** | `tests/security_gates.rs::sec_l3_04` |
| **`SEC-L3-05`** | Geofence / `JurisdictionTag` bypass immunity (PCB + `PathSelector` + data-plane `AsTrustStore` cross-check defeating colluding AS) | **PASS** | `tests/security_gates.rs::sec_l3_05` (incl. Attack 5c colluding-AS spoof, `[FINDING-L3-2]`) |
| **`SEC-L3-06`** | Zero amplification (silent drop) & malformed header corpus immunity (2,000-case fuzz, `u32::MAX`, truncated/trailing) | **PASS** | `tests/security_gates.rs::sec_l3_06` |

### 1.6 `rnet-name` Gates (`SEC-NAME-01..05`) — **SIGNED OFF (8/8 tests)**

| Gate ID | Requirement | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **`SEC-NAME-01`** | Blinded query privacy (keyed BLAKE3 `storage_key` + ChaCha20-Poly1305 `EncryptedRecordBox` with AAD; 0 plaintext bytes in DHT/wire) | **PASS** | `tests/security_gates.rs::sec_name_01` |
| **`SEC-NAME-02`** | Record forgery, rollback & expiry replay immunity (`verify_strict`, `NodeId == H(pk)`, `[inception, expiration]`, monotonic version floor) | **PASS** | `tests/security_gates.rs::sec_name_02` |
| **`SEC-NAME-03`** | Split-view equivocation detection (256-bit SMT + witness-quorum STH + RFC 6962 consistency & mandatory rightmost-leaf tip proof + witness union-merge) | **PASS** | `tests/security_gates.rs::sec_name_03`, `tests::sth_log_rfc6962_consistency_exhaustive_pairs` (`[FINDING-NAME-1]`, `[2]`, `[2b]`) |
| **`SEC-NAME-04`** | DHT Sybil / eclipse poisoning immunity (signed RPC challenges binding `PeerInfo` & payloads, AS/subnet-diverse k-buckets, ping-before-evict, 3-way disjoint lookup) | **PASS** | `tests/security_gates.rs::sec_name_04` (`[FINDING-NAME-2]`, `[FINDING-NAME-3]`) |
| **`SEC-NAME-05`** | Opt-in legacy `:53` / DoH bridge disabled by default; RFC 1035 loop/OOB-ptr/embedded-dot/opcode/TTL-clamp & `TC=1` anti-amplification | **PASS** | `tests/security_gates.rs::sec_name_05` (`[FINDING-NAME-4]`) |

### 1.7 `rnet-app` Gates (`SEC-APP-01..04`) — **SIGNED OFF (9/9 tests)**

| Gate ID | Requirement | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **`SEC-APP-01`** | Capability forgery & strictly monotonic attenuation (Ed25519 root + Macaroon HMAC chain; subset actions/paths, earlier expiry, `MaxUses`) | **PASS** | `sec_app_01_*` (forged root, escalation, stripped caveat, extended expiry, widened/sibling prefix) |
| **`SEC-APP-02`** | Cross-session & cross-audience replay rejection (constant-time `ct_eq_32` binding of holder, audience, session channel, uniform `403`) | **PASS** | `sec_app_02_*` |
| **`SEC-APP-03`** | Domain-separated BLAKE3 Merkle chunk tamper, truncation, swap & leaf-as-internal substitution detection (incremental per-chunk) | **PASS** | `sec_app_03_*` |
| **`SEC-APP-04`** | Framing, memory DoS & HTTP-bridge smuggling immunity (pre-alloc caps, Slowloris reaper, transactional mux rollback, per-token/holder `MaxUses` quotas, `Drop` zeroize, strict ASCII/CL) | **PASS** | `sec_app_04_dedup_path_index_rpc_quota_and_nonce_flood_isolation`, `sec_app_04_drop_zeroization_debug_redaction_and_end_to_end_server`, `sec_app_04_framing_oom_caps_caveat_depth_header_flood_and_slow_streams`, `sec_app_04_control_byte_smuggling_and_aegis_bridge_hardening` (`[FINDING-APP-1..4]`) |

### 1.8 `rnet-stack` Gates (`SEC-STACK-01..04`) — **SIGNED OFF (27/27 tests, Win64 + Linux GNU + Live LAN & Staging Proofs)**

| Gate ID | Requirement | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **`SEC-STACK-01`** | Zero hardcoded keys/PSKs/dev seeds in production paths (`src/` outside `#[cfg(test)]`) | **PASS** | `tests/full_stack_gates.rs::sec_stack_01_zero_hardcoded_keys_in_rnet_stack_prod_sources` + workspace audit across all 7 crates |
| **`SEC-STACK-02`** | Mutual cryptographic identity auth & cert expiry enforcement on every hop (`NEWNET-CERT1`, `AGT2` `ct_eq_32` allowlist, untrusted-peer rejection) | **PASS** | `finding_stack_5_inbound_expired_cert_evicted_and_max_peers_enforced`, `sec_stack_02_full_7_layer_e2e_pipeline_and_untrusted_peer_rejection`, plus live LAN untrusted-rogue rejection (`neighbors=0, dropped_untrusted_peer=1`) |
| **`SEC-STACK-03`** | Live 2-machine Windows <-> Linux MITM tamper, replay rejection & Win64/Linux ASM parity | **PASS** | `finding_stack_1_2_3_agt2_anti_amp_replay_spoof_tamper_and_reasm_caps`, `punch_syn_reflection_rejected_and_replay_acks_strictly_bounded`, `sec_stack_03_wire_mitm_tamper_replay_and_asm_parity`, plus live LAN tamper/replay drops & ASM parity (`#51`/`#54`) |
| **`SEC-STACK-04`** | Live testbed hygiene (`19000..=19100` only, `0600`/owner-only keyfiles scrubbed on teardown, existing host services untouched) | **PASS** | `sec_stack_04_safe_ports_and_ephemeral_keyfile_acl_and_scrub_on_drop` (`[FINDING-STACK-6]`), `WIN_EPHEM_KEY_EXISTS=False`, `LINUX_EPHEM_KEY_EXISTS=False`, existing host services verified active before & after |

---

## 2. Core & Full-Stack Adversarial Findings Registry (Passes 1, 2, 2A & 2B — 24 Findings)

### 2.1 `rnet-asm` & `rnet-core` (Pass 1 — 4 Findings)

| ID | Sev | Gate(s) | File / Surface | Root Cause & Exploit Scenario | Remediation Implemented | Proof Test |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- |
| **`FINDING-ASM-1`** | **LOW** | `SEC-ASM-06`, `SEC-ASM-07` | `crates/rnet-asm/src/ring.rs` (`RingInner::drop`) | `PacketSlot::zero_all` wrote `Relaxed` atomic zeros right before heap deallocation without a `black_box` observation barrier, risking compiler dead-store elision of cleared packet slots under `-O3`. | Wrote `core::hint::black_box(0)` in `PacketSlot::zero_all` and added `core::hint::black_box(&self.slots)` before `compiler_fence(Ordering::SeqCst)` in `Drop for RingInner`. | `sec_asm_07_spsc_packet_ring_bounded_lockfree_multithread` + `-O3` `.s` check |
| **`FINDING-CORE-1`** | **HIGH** | `SEC-CORE-05` | `crates/rnet-core/src/identity.rs` (`save_keyfile_new`) | **Windows plaintext ACL race:** created keyfile with inherited parent DACL, wrote plaintext Ed25519+X25519 secrets, synced, closed, and ONLY THEN invoked `icacls` — exposing private keys to local users during the write window. | On Windows, atomically creates an empty 0-byte file (`create_new(true)`), runs `restrict_windows_acl(path)` (`icacls /inheritance:r /grant:r <DOMAIN>\<USER>:F`) **before writing any secret bytes**, then writes `&encoded` and scrubs buffers. | `sec_core_05_06_identity_newnet_binding_redaction_and_keyfile_acls` |
| **`FINDING-CORE-2`** | **HIGH** | `SEC-CORE-04`, `05`, `06` | `crates/rnet-core/src/identity.rs` (`load_keyfile`, `decode_keyfile_bytes`) | **Unix stat-then-open TOCTOU + unbounded `fs::read` OOM/FIFO hang + partial-parse secret leak:** `fs::metadata(path)` preceded `fs::read(path)`; pointing at a huge file/FIFO caused OOM/hang before checking `len > 512`; failing on `x_line` returned early without scrubbing `ed_secret`. | Opens `File::open(path)` first, verifies `file.metadata()` (`is_file()` + Unix `!unix_mode_is_too_open`) on the open fd, reads via bounded `file.take(513)`, and wraps both decoded keys in `SecretBytes<32>` so `Drop` scrubs on every error path. | `sec_core_05_06_identity_newnet_binding_redaction_and_keyfile_acls` (oversized 8 KiB + partial-parse tests) |
| **`FINDING-CORE-3`** | **MED** | `SEC-CORE-02`, `04`, `07`, `SEC-ALL-04` | `crates/rnet-core/src/{crypto,cookie,lib}.rs` | Missing `NonceExhausted` boundary test at `u64::MAX`; `CookieEngine::rotate` used `saturating_add(1)` which at `Epoch(u64::MAX)` desynced `previous_key` and reused the `u64::MAX` salt; missing randomized malformed-wire fuzz loop. | Added `try_rotate`/`try_rotate_deterministic` using `checked_add(1)` entering fail-closed `exhausted = true` + scrubbing keys at `Epoch(u64::MAX)`; added `u64::MAX` ratchet test & 500-case wire fuzz loop. | `crypto::tests::sec_core_02_ratchet_hard_fails_before_u64_max_wrap`, `sec_core_04_bounded_zero_panic_wire_reader_writer`, `sec_core_07_replay_window_256_and_stateless_cookie_engine` |

### 2.2 `rnet-l2` (Pass 2 — 3 Findings)

| ID | Sev | Gate(s) | File / Surface | Root Cause & Exploit Scenario | Remediation Implemented | Proof Test |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- |
| **`FINDING-L2-1`** | **HIGH** | `SEC-L2-01` | `crates/rnet-l2/src/node.rs` (`on_data_frame`) | **`FLAG_SWITCHED` source identity spoofing bypass:** In `Alice -- Bob -- Mallory`, once `Alice` entered `Bob`'s LSDB, `Mallory` (with no link to Alice) could forge `LinkFrame { src_node: Alice, dst_node: Bob }` simply by setting `FLAG_SWITCHED` on her own authenticated link because Bob only checked `lsdb.contains_key(&src_node)`. | Enforced strict symmetric **Reverse-Path Filtering (uRPF)** on verified shortest-path ECMP routes for transit `FLAG_SWITCHED` frames (`routes.get(&src_node).is_some_and(|r| r.next_hops.contains(&ingress_neighbor))`, else `DropReason::IdentitySpoof`). | `tests/security_contract.rs::sec_l2_01` (Attack 1e) & `sec_l2_05` (Sub-test B2) |
| **`FINDING-L2-2`** | **MED** | `SEC-L2-01`, `SEC-L2-02` | `crates/rnet-l2/src/{wire,node}.rs` (`on_link_state_frame`) | Accepted `lsa_seq == 0` and omitted `allowed_peers` check on `lsa.origin`, letting untrusted offline-signed identities occupy `lsdb` slots under allowlist mode. | Rejected `lsa.lsa_seq == 0` (`DropReason::InvalidLsa`) and enforced `config.allowed_peers` against `lsa.origin` (`DropReason::UntrustedPeer`) prior to LSDB insertion. | `tests/security_contract.rs::sec_l2_01` (Attack 1f) |
| **`FINDING-L2-3`** | **LOW** | `SEC-L2-01` | `crates/rnet-l2/src/node.rs` (`initiate_link`) | Concurrent explicit `iface != InterfaceId::LOCAL` handshakes to different `(peer_locator, expected_peer)` targets could collide on the same `InterfaceId` before completion. | Rejected explicit `iface` reservations with `L2Error::InvalidInterface` whenever another `pending_init` already owns that `iface` for a different peer. | `tests/security_contract.rs::sec_l2_01` (interface collision check) |

### 2.3 `rnet-l3` (Pass 2 — 2 Findings)

| ID | Sev | Gate(s) | File / Surface | Root Cause & Exploit Scenario | Remediation Implemented | Proof Test |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- |
| **`FINDING-L3-1`** | **CRIT** | `SEC-CORE-01`, `SEC-L3-02` | `crates/rnet-l3/src/trust.rs` (`AsSecretKey::compute_hf_mac`) | **Wegman-Carter M127 OTP pad reuse on multi-egress beacon fan-out:** `derive_hf_pad` omitted `hf.ingress`, `hf.egress`, `hf.expiry`, and `hf.jurisdiction`. Fanning out one transit PCB onto 2+ egress interfaces (or finalizing + extending) reused the identical 16-byte OTP pad under the same `hf_key_r`, enabling algebraic recovery of `hf_key_r`. | Bound ALL hop fields into the HMAC-SHA256 OTP pad derivation (`path_nonce, ts_be, exp_be, as_be, in_be, out_be, dir_b, jur_be, prev_hf_mac`) under `rnet-v1:l3:hf-mac-pad`. | `trust::tests::sec_core_01_hf_otp_pad_unique_across_multi_egress_fanout`, `tests/security_gates.rs::sec_l3_02` |
| **`FINDING-L3-2`** | **HIGH** | `SEC-L3-05` | `crates/rnet-l3/src/{router,endpoint}.rs` (`BorderRouter::forward_packet`, `L3Endpoint`, `CrossHostAsNode`) | **Data-plane geofence bypass via colluding-AS `JurisdictionTag` spoofing:** Wire `HopField.jurisdiction` was checked against `PathPolicy`, but NOT cross-checked against `AsTrustStore[h.as_id]`. A colluding forbidden AS (`AS 500`, registered as `JUR(999)`) could stamp a genuine MAC claiming `JurisdictionTag::CH` and traverse geofenced border routers. | Cross-checked EVERY hop `h` in `&pkt.hops` against `AsTrustStore[h.as_id]` (requiring trusted AS, `h.jurisdiction == anchor.jurisdiction`, and `policy.permits_jurisdiction`); `BorderRouter` fails closed if geofence policy lacks an `AsTrustStore`. | `tests/security_gates.rs::sec_l3_05` (Attack 5c colluding-AS spoof) |

### 2.4 `rnet-name` (Pass 2 — 5 Findings)

| ID | Sev | Gate(s) | File / Surface | Root Cause & Exploit Scenario | Remediation Implemented | Proof Test |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- |
| **`FINDING-NAME-1`** | **CRIT** | `SEC-NAME-03` | `crates/rnet-name/src/{smt,resolver,dht}.rs` | **`SignedTreeHead::log_root` cryptographically uncoupled from `sth.smt_root` for `tree_version >= 2`:** `ConsistencyProof::verify` only proved `old_log_root` is a prefix of `new_log_root`, NOT that `sth.log_leaf_hash()` (binding `smt_root`) is the rightmost leaf of `new_log_root`. A malicious zone could submit `STH_2_EVIL` carrying `R_MITM` alongside an honest `ConsistencyProof` for `R_HONEST`, fooling witnesses, DHT, and resolvers. | Added mandatory RFC 6962 rightmost-leaf inclusion proof (`SignedTreeHead::log_tip_proof`, bound in `canonical_body()`) verified unconditionally for ALL `tree_version >= 1` across `verify_zone_signature`, `WitnessNode::cosign_sth`, `verify_sth_consistency`, `SovereignResolver::verify_and_pin_sth`, and `DhtNode::store_sth` (`log_leaves.last() == log_leaf_hash()`). | `tests::sth_log_rfc6962_consistency_exhaustive_pairs`, `tests/security_gates.rs::sec_name_03` (`STH_2_EVIL` exploit) |
| **`FINDING-NAME-2`** | **HIGH** | `SEC-NAME-03`, `SEC-NAME-04` | `crates/rnet-name/src/{dht,resolver}.rs` | **STH witness-stripping / `log_leaves`-wipe overwrite DoS, `put_sth` honesty-oracle cheat, & unpinned cross-version split-view blind spot:** Same-version `store_sth` overwrote valid quorum STHs with witness-stripped copies and empty `log_leaves`; `put_sth` peeked at `n.behavior == Honest`; `fetch_verified_sth` missed under-quorum same-version zone equivocation and unpinned cross-version conflicts; trailing AEAD failures masked `RecordExpired`/`RollbackDetected`. | Validated all witness signatures in `store_sth`, checked `(smt_root, log_root, epoch_salt, epoch)` for equivocation, preserved non-empty `log_leaves`, enforced strict prefix extension; switched `put_sth` to real AS/subnet-diverse selection; detected same-version zone conflicts & unpinned cross-version forks; preserved high-signal errors. | `tests/security_gates.rs::sec_name_03`, `sec_name_04` |
| **`FINDING-NAME-2b`** | **HIGH** | `SEC-NAME-03`, `SEC-NAME-04` | `crates/rnet-name/src/dht.rs` (`DhtNode::store_sth`) | **Rogue witness-signature replacement DoS (caught on re-audit):** Same-version `store_sth` only rejected `new_sigs.len() < existing_sigs.len()`, letting an attacker replace 3 trusted witness signatures `{W0, W1, W2}` with 3 valid signatures from freshly generated random keys `{R0, R1, R2}`, erasing trusted quorum signatures and causing `InsufficientWitnessQuorum`. | Replaced overwrite with **union-merge** of same-version witness signatures (preserving every existing witness signature first, appending new distinct valid pubkeys via `ct_eq_32` up to `MAX_WITNESSES`, rejecting empty-witness downgrades). | `tests/security_gates.rs::sec_name_03` (3 rogue witness replacement attack) |
| **`FINDING-NAME-3`** | **HIGH** | `SEC-NAME-04` | `crates/rnet-name/src/dht.rs` (`RpcChallengeResponse`) | **Unsigned `PeerInfo` metadata & RPC payload in challenges:** `RpcChallenge` signed only `(challenger, target_peer, op, nonce, expires_unix)`, allowing an on-path attacker to alter `peer.{as_id, subnet_prefix, locator}` on `JoinBucket` or swap a `Store` box with `version = u64::MAX` garbage under an honest publisher's signature. | Bound domain-separated BLAKE3 hashes of `(as_id, subnet_prefix, locator)` AND operation payload digests (`Store`/`FindValue`/`Ping`/`JoinBucket`) into the 169B `RpcChallenge` signing preimage; capped pending challenges per peer (`MAX_PENDING_CHALLENGES_PER_PEER = 4`) and validated all `DhtConfig` caps `>= 1`. | `tests/security_gates.rs::sec_name_04` (metadata tamper, box-swap, challenge flood) |
| **`FINDING-NAME-4`** | **MED** | `SEC-NAME-05` | `crates/rnet-name/src/legacy_dns.rs` | RFC 1035 parser allowed literal `.` (`0x2E`) inside wire labels (label-boundary confusion); accepted non-standard queries (`OPCODE != 0`, `ANCOUNT != 0`, `NSCOUNT != 0`); synthesized legacy RR TTLs were not clamped to `valid_until_unix - now_unix`. | Rejected embedded `.` inside wire labels (`InvalidLabelBytes`), rejected non-zero `OPCODE`/`ANCOUNT`/`NSCOUNT` on UDP & DoH, and clamped synthesized RR TTL to remaining record lifetime. | `tests/security_gates.rs::sec_name_05` |

### 2.5 `rnet-app` (Pass 2 — 4 Findings)

| ID | Sev | Gate(s) | File / Surface | Root Cause & Exploit Scenario | Remediation Implemented | Proof Test |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- |
| **`FINDING-APP-1`** | **HIGH** | `SEC-APP-04` | `crates/rnet-app/src/server.rs` | **Unbounded `path_index` OOM DoS via deduplicated `PUT` + unguarded RPC body/output size:** Repeated `PUT /objects/<unique-1KiB-path>` with the same 0B body hit `already_present == true`, bypassing `max_objects` and `max_total_storage_bytes` while growing `path_index` without bound; RPC routes ignored `max_object_bytes`. | Added `max_paths` (`DEFAULT_MAX_PATHS = 4096`) enforced before insertion with `checked_add(1)` on `ref_counts`; enforced `<= max_object_bytes` on both inbound RPC bodies and handler outputs. | `sec_app_04_dedup_path_index_rpc_quota_and_nonce_flood_isolation` |
| **`FINDING-APP-2`** | **HIGH** | `SEC-APP-04`, `SEC-APP-01` | `crates/rnet-app/src/capability.rs` | **Global `MaxUses` nonce-table exhaustion DoS:** One holder of a single low-privilege token could append 32 random `MaxUses` caveats offline and invoke `verify()` 128 times to fill all 4,096 global `nonce_uses` slots, locking out every legitimate user's `MaxUses` tokens until token expiry. | Added strict per-token (`MAX_NONCES_PER_TOKEN = 16`) and per-holder (`MAX_NONCES_PER_HOLDER = 64`) quotas alongside global `MAX_TRACKED_NONCES` with expired-entry purging, isolating honest holders. | `sec_app_04_dedup_path_index_rpc_quota_and_nonce_flood_isolation` |
| **`FINDING-APP-3`** | **HIGH** | `SEC-CORE-05`, `06`, `SEC-APP-04` | `crates/rnet-app/src/{frame,capability,aegis}.rs` | **Secret token/key leaks in `Debug` & missing `Drop`/error-path zeroization:** `AppRequestFrame`, `VerifiedCapability`, and `AegisHttpRequest` exposed raw `capability_bytes`/`token_id`/`x-rnet-capability` in `Debug` and left buffers un-zeroized on `Drop` or decode/validation error paths. | Implemented redacted `Debug` + `Drop` `secure_zero` across `AppRequestFrame`, `AppStreamMux`, `CapabilityRoot`, `Caveat`, `VerifiedCapability`, `AegisHttpRequest`, and RAII `ZeroizingVec`/`ZeroizingString`/`SecretBytes` guards across all error paths. | `sec_app_04_drop_zeroization_debug_redaction_and_end_to_end_server` |
| **`FINDING-APP-4`** | **MED** | `SEC-APP-04` | `crates/rnet-app/src/{aegis,validate,frame}.rs` | **HTTP bridge smuggling edge cases & mux buffer/rollback hygiene:** `Content-Length` accepted `+5`; non-ASCII/C1 (`U+0085`), `Trailer`, and `%3f`/`%23` bypassed filters; `FLAG_HAS_MERKLE` allowed on non-Response frames; default `MAX_STREAM_BUFFER_BYTES` (256 KiB) was smaller than `20 + MAX_FRAME_LEN`; multi-frame `feed_bytes` error stranded earlier frames. | Required canonical unsigned ASCII digits for `Content-Length`, blocked `Trailer`/C1/non-ASCII/`%3f`/`%23`, rejected `FLAG_HAS_MERKLE` on non-Responses, raised default stream buffer to 512 KiB (capped at 1 MiB/4 MiB), and made `feed_bytes` rollback atomically. | `sec_app_04_framing_oom_caps_caveat_depth_header_flood_and_slow_streams`, `sec_app_04_control_byte_smuggling_and_aegis_bridge_hardening` |

### 2.6 `rnet-stack` Full-Stack & Core Adapters (Pass 2A & Pass 2B — 6 Findings)

| ID | Sev | Gate(s) | File / Surface | Root Cause & Exploit Scenario | Remediation Implemented | Proof Test |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- |
| **`FINDING-STACK-1`** | **HIGH** | `SEC-CORE-04`, `SEC-APP-04` | `crates/rnet-stack/src/aegis_bridge.rs` (`BoundedReassembler`) | `feed()` did not bound per-fragment length (`MAX_FRAG_PAYLOAD`), per-message total bytes, or global inflight reassembly RAM across 64 slots, allowing oversized fragments to exhaust >1 GiB RAM. | Enforced per-frag `<= 1100B`, per-message `<= MAX_AEGIS_BODY_LEN + 65_536`, and global inflight `<= 16 MiB` with exact byte accounting across insert/evict/complete. | `finding_stack_1_2_3_agt2_anti_amp_replay_spoof_tamper_and_reasm_caps` |
| **`FINDING-STACK-2`** | **CRIT** | `SEC-L2-04`, `SEC-STACK-02`, `03` | `crates/rnet-stack/src/aegis_bridge.rs` (`AegisTunnelBridge`) | **`PT_INIT_WITH_COOKIE` handshake replay DoS:** Noise_IK msg1 carries no responder randomness and the stateless cookie remains valid across the epoch (+grace), so replaying one captured `PT_INIT_WITH_COOKIE` repeatedly spawned unlimited `BridgeSession`s, unbounded `events`, and repeated `PT_RESP` replies. | Added bounded 256-entry `BLAKE3("rnet-v1:stack:aegis-hs-replay\0" || noise_msg1)` replay cache rejecting replayed `PT_INIT_WITH_COOKIE` with 0B emitted; capped `MAX_BRIDGE_SESSIONS = 64`, `MAX_BRIDGE_EVENTS = 256`, `MAX_PENDING_INITS = 64`, retiring prior session per `peer_label`. | `finding_stack_1_2_3_agt2_anti_amp_replay_spoof_tamper_and_reasm_caps` |
| **`FINDING-STACK-3`** | **HIGH** | `SEC-CORE-03`, `SEC-STACK-03` | `crates/rnet-stack/src/aegis_bridge.rs` (`on_cookie_reply`, `on_resp`, `on_data`) | Initiator `client_nonce` was not bound into cookie / `PT_COOKIE_REPLY` (duplicate/spoofed reply overwrote `noise_hs`); `on_resp` removed `pending_init` before verifying Noise_IK msg2 (6-byte spoof killed handshake); `on_data` skipped `peer_locator` verification. | Bound `(peer_locator, client_nonce)` into cookie (`45B` reply, `0.30x` amp) verified via `ct_eq_16`, ignored duplicate replies, validated exact 57B `PT_RESP` without removing `pending_init` on failed AEAD, and checked `peer_locator == sess.peer_locator` in `on_data`. | `finding_stack_1_2_3_agt2_anti_amp_replay_spoof_tamper_and_reasm_caps` |
| **`FINDING-STACK-4`** | **MED** | `SEC-CORE-01`, `SEC-STACK-03` | `crates/rnet-stack/src/holepunch.rs` | `PT_PUNCH_SYN` MAC omitted `(sender_addr, receiver_addr)`, permitting self-reflection and unbounded ACK emission on replayed `PT_PUNCH_SYN` frames. | Bound directional `(sender_addr, receiver_addr)` into `hmac_sha256_parts` and capped ACKs to `MAX_ACKS_PER_NONCE = 4` per `(peer, nonce)` in a 64-entry bounded ring. | `punch_syn_reflection_rejected_and_replay_acks_strictly_bounded` |
| **`FINDING-STACK-5`** | **HIGH** | `SEC-STACK-02`, `SEC-CORE-06` | `crates/rnet-stack/src/newnet_adapter.rs` | **Inbound expired `NEWNET-CERT1` bypass:** `register_certified_peer` pinned `expiry: u64::MAX` in `newnet::Node.records`, and `poll`/`drain_incoming_streams` never checked `cert_expiry_unix`, allowing expired peers to deliver inbound `SessionDatagram`s indefinitely. | Added proactive `evict_expired_peers(now_unix)` in `poll_at`/`recv_session_data_at` removing expired peers from `endpoint.node.records` and closing/scrubbing sessions; enforced `max_peers` and `secure_zero` on `close_peer`/handover/`Drop`. | `finding_stack_5_inbound_expired_cert_evicted_and_max_peers_enforced` |
| **`FINDING-STACK-6`** | **MED** | `SEC-CORE-04`, `06`, `SEC-APP-04` | `crates/rnet-stack/src/{pipeline.rs,bin/rnet-live.rs}` | **Merkle stream pre-alloc OOM, error-path secret retention & unbounded descriptor read:** `verify_merkle_stream` allocated `Vec::with_capacity(manifest.total_len)` before bounding against `MAX_OBJECT_LEN` or `expected_chunks()`; Windows `write_ephemeral_secret_file` and `rnet-live.rs` capability buffers missed `Drop` scrubbing on early `?` error paths; `PeerBootstrapDescriptor` read used unbounded `fs::read_to_string`. | Enforced `manifest.total_len <= MAX_OBJECT_LEN` and `proofs.len() as u64 == verifier.expected_chunks()` before allocation; added RAII `ZeroizingBytes` (`Drop` `secure_zero` + redacted `Debug`) across `write_ephemeral_secret_file`, `run_local_full_stack_e2e` (`session_salt` in `SecretBytes<32>`), and `rnet-live.rs` `cap_bytes`/`saved_cap`; bounded `PeerBootstrapDescriptor::read_from_file` (`is_file()` + `.take(8193)`, `<= 8192B`, `<= 16` lines). | `tests/full_stack_gates.rs::sec_stack_04_safe_ports_and_ephemeral_keyfile_acl_and_scrub_on_drop` (`total_len = 1<<50` + oversized descriptor proofs) |

---

## 3. Dual-Backend x86_64 ASM Verification & Cross-OS Benchmarks

Verified with `cargo test` (`default`, `--no-default-features`, `--release`) and `cargo run --release -p rnet-asm --example bench` on both **Windows 11 x86_64 MSVC** (`rustc 1.99.0`, AMD Ryzen 9 7900X) and **Ubuntu 24.04 Linux x86_64 GNU** (`rustc 1.101.0`, AMD Ryzen 9 3900X, `avx2` + `sse4.2`, no AVX-512):

| Kernel (`rnet-asm`) | Win64 MSVC (Ryzen 9 7900X) | Linux x86_64 GNU (Ryzen 9 3900X) | Scalar Parity |
| :--- | :--- | :--- | :---: |
| **`wc_mac_m127` (4 KiB)** | **2.74 GB/s** vs 0.88 GB/s scalar (**3.12x**) | **2.66 GB/s** vs 0.85 GB/s scalar (**3.14x**) | Bit-identical |
| **`crc32c` (4 KiB)** | **2.65 GB/s** vs 0.26 GB/s scalar (**10.16x**) | **3.37 GB/s** vs 0.25 GB/s scalar (**13.32x**) | Bit-identical |
| **`xor_distance_32 + common_prefix_len_32`** | **175.17 Mops/s** (`26.8 cyc/op`, **1.02x**) | **162.44 Mops/s** (`23.5 cyc/op`, **1.19x**) | Bit-identical |
| **`SpscPacketRing` (128B, pure-safe Atomics)** | **14.74 Mpkt/s** (**1.89 GB/s**) | **16.93 Mpkt/s** (**2.17 GB/s**) | Lock-free `forbid(unsafe_code)` |

---

## 4. Phase 2B Live 2-Machine Wire Audit & Final Metrics

**Status:** **SIGNED OFF (`43/43` Gates PASS, `24/24` Findings Remediated, `0` Open).**

### 4.1 Dual-OS Full 7-Crate Workspace Test Matrix (`RUSTFLAGS="-D warnings"`)

All 7 workspace crates (including the Wave 4 site origin & gateway modules) were verified bit-for-bit SHA-256 identical across Windows and Linux and passed with **0 warnings** across all three build profiles:

| Crate | Tests | Win64 MSVC (`default` / `--no-default-features` / `--release`) | Linux x86_64 GNU (`default` / `--no-default-features` / `--release`) |
| :--- | :---: | :---: | :---: |
| `rnet-asm` | 6 | PASS (0 warnings) | PASS (0 warnings) |
| `rnet-core` | 6 | PASS (0 warnings) | PASS (0 warnings) |
| `rnet-l2` | 10 | PASS (0 warnings) | PASS (0 warnings) |
| `rnet-l3` | 10 | PASS (0 warnings) | PASS (0 warnings) |
| `rnet-name` | 8 | PASS (0 warnings) | PASS (0 warnings) |
| `rnet-app` | 9 | PASS (0 warnings) | PASS (0 warnings) |
| `rnet-stack` | 27 | PASS (0 warnings) | PASS (0 warnings) |
| **Total** | **76** | **76 / 76 PASS** | **76 / 76 PASS** |

### 4.2 Live 2-Machine Cross-Host Wire Proof (`Windows 192.0.2.10` <-> `Linux 198.51.100.20`, RFC 5737 Doc IPs)

Executed live using `rnet-live` over real LAN UDP sockets on safe free ports **`19010 / 19011 / 19020 / 19030`** with simultaneous UDP hole-punching (**zero firewall edits**) and ephemeral `OsRng` identities:

- **Full 7-Layer End-to-End Flow (`WIN_EXIT=0`, `LINUX_EXIT=0`):**
  1. **L5.5 (`rnet-name`):** Client resolved `"edge.sovereign.rnet"` -> `AS64513`, `locator = 198.51.100.20:19010` over blinded DHT + 256-bit SMT + 2/3 witness-quorum STH (**zero plaintext on DHT/wire**).
  2. **L2 (`rnet-l2`):** Simultaneous hole-punch (`192.0.2.10:19010 <-> 198.51.100.20:19010`, `20ms` server / `152ms` client) -> authenticated Quad-DH + stateless-cookie + `ForwardSecretRatchet` link UP.
  3. **L3 (`rnet-l3`):** Chained Ed25519 `PathBeacon` verified & admitted into `PathSelector`; `wc_mac_m127` Hop Field packet forwarding verified live across ASes.
  4. **L4/L5 (`newnet`):** Live Wire v2 BBRv1 + `NEWNET-CERT1` Noise_IK encrypted session established on `:19020` (`rtt=428ms`).
  5. **L7 (`rnet-app`):** Authorized capability `PUT` stored 18 KiB asset (`18,432B`, BLAKE3 root `a671b730b275f697c0b4923ad3eb7f061916cfaf19842b9c546c65fc9de9c6b8`), attenuated `DELETE` escalation rejected live with uniform `403`, and `GET` streamed 5 BLAKE3 Merkle chunks verified byte-exact by `IncrementalMerkleVerifier` (1-bit chunk tamper rejected).
  6. **`RedeemedAegis` (`AGT2` + `AegisAppBridge`):** Live `Noise_IK` + PQ-PSK session (`sid=1`) bridged `GET /objects/live/sovereign-asset.bin` -> `200 OK` (`18,432B` byte-exact, BLAKE3 root matched, zero `[F5]` debug header leaks).
- **Live Adversarial Wire Proofs (`SEC-STACK-02`, `SEC-STACK-03`):**
  - **Untrusted rogue peer rejection:** Live peer with unapproved identity rejected fail-closed across LAN (`neighbors=0, dropped_untrusted_peer=1`).
  - **Inline wire tamper & replay rejection:** `l2_aead_dropped=1`, `l2_replay_dropped=1`, `l3_router_dropped=1`, `AGT2 auth_rejections=2`, plus live L7 1-bit Merkle chunk tamper rejection.
  - **Win64 MSVC <-> Linux x86_64 GNU ASM Bit-Identical Parity (exchanged live over signed L3):**
    - `wc_mac_m127 = c3c99baf3090053bac7febda89ae801e`
    - `crc32c = 0xa3e4df8a`
    - `common_prefix_len_32 = 92`, `kademlia_bucket_index = 163`, `lpm_match_batch_32 = (2, 120)`
- **Testbed Hygiene (`SEC-STACK-04`):**
  - Ephemeral `OsRng` keyfiles created `0600` (Linux) / owner-only `icacls` (Windows), scrubbed and deleted on teardown (`WIN_EPHEM_KEY_EXISTS=False`, `LINUX_EPHEM_KEY_EXISTS=False`, zero stray temp descriptors).
  - Existing production repositories (`git status` clean) and existing host services on the Linux test peer verified healthy and untouched both BEFORE and AFTER live testing.

---

## 5. Wave 4 Static-Site Origin & Hardened HTTP/1.1 Gateway Audit (Pass 4A & 4B)

**Status:** **SIGNED OFF (`9/9` Wave 4 findings remediated & verified; `33/33` cumulative findings closed, `0` open; `76/76` dual-OS workspace tests PASS with `RUSTFLAGS="-D warnings"`).**

Wave 4 introduced standing production daemons routing real static websites end-to-end across all 7 layers of RedeemedNet (`crates/rnet-stack/src/site_fs.rs`, `http_ingress.rs`, `site_runtime.rs`, `src/bin/rnet-site-origin.rs`, `src/bin/rnet-site-gateway.rs`, `tests/site_gateway_gates.rs`, and hardened generic templates `deploy/systemd/rnet-site-{origin,gateway}.service`). Independent red-team review (`Pass 4A` on `site_fs.rs` + `http_ingress.rs` and `Pass 4B` on `site_runtime.rs`, binaries & systemd units) uncovered **9 concrete security findings** (5 HIGH, 4 MEDIUM) — all 9 remediated and locked down with automated exploit tests:

| ID | Sev | Gate(s) | File / Surface | Root Cause & Exploit Scenario | Remediation Implemented | Proof Test |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- |
| **`FINDING-W4-1`** | **HIGH** | `SEC-CORE-04`, `SEC-APP-04` | `crates/rnet-stack/src/site_fs.rs` (`walk_dir`, `insert_asset`) | **Symlink-swap TOCTOU & duplicate-path hash corruption:** `walk_dir` opened files via plain `File::open` without `O_NOFOLLOW` or post-open `(dev, ino)` pinning; `insert_asset` allowed overwriting an existing `canonical_url` in `from_entries` without adjusting `total_bytes` and left stale `by_hash` entries pointing to a mismatched asset. | Added pure-safe `open_regular_nofollow` (`O_NOFOLLOW = 0x20000` on Linux x86/x86_64 via `OpenOptionsExt::custom_flags`) + Unix post-open `(md.dev(), md.ino()) == (lmd.dev(), lmd.ino())` pinning; `insert_asset` now fails closed (`Err(SiteFsError::InvalidPath)`) on duplicate `canonical_url`. | `site_fs::tests::from_entries_rejects_duplicate_canonical_paths` + symlink rejection suite |
| **`FINDING-W4-2`** | **HIGH** | `SEC-APP-04`, `SEC-ALL-03` | `crates/rnet-stack/src/site_fs.rs` (`normalize_http_path`, `is_safe_fs_segment`) | **Percent-encoded meta-file bypass & Windows NTFS trailing-dot aliasing:** `normalize_http_path` permitted percent-encoded ASCII letters/underscores (`/%5fheaders`, `/_%68eaders`, `/%5fredirects`) and trailing-dot segments (`/_headers.`, `/index.html.`), enabling meta-file disclosure on Windows NTFS. | Rejected ANY `'%'` in `path_part` before `'?'` (preserving query parameters like `/?q=a%20b`) and rejected `seg.ends_with('.')` in both `normalize_http_path` and `is_safe_fs_segment` alongside case-insensitive dotfile / `_headers` / `_redirects` blocks. | `site_fs::tests::*` + `tests/site_gateway_gates.rs` (`/%5fheaders`, `/_headers.`, `/.env` proofs) |
| **`FINDING-W4-3`** | **HIGH** | `SEC-APP-04` | `crates/rnet-stack/src/http_ingress.rs` (`parse_host_header`, `FORBIDDEN_SMUGGLING_HEADERS`) | **`Host` parser bypass & missing `TE` smuggling header:** Accepted invalid bracketed IPv6 strings (`[::::]`, `[deadbeef]`), trailing-dot FQDN host-desync (`site.example.`), and invalid DNS label hyphens/lengths; omitted `TE` (`TE: trailers`/`TE: chunked`) from forbidden smuggling headers. | Validated bracketed IPv6 via `std::net::Ipv6Addr` with canonical formatting, rejected trailing `.` and invalid DNS labels (`1..=63`, no leading/trailing `-`), and added `"te"` to `FORBIDDEN_SMUGGLING_HEADERS` (`400 Bad Request`). | `http_ingress::tests::*` + `tests/site_gateway_gates.rs` |
| **`FINDING-W4-4`** | **MED** | `SEC-APP-04`, `SEC-ALL-03` | `crates/rnet-stack/src/http_ingress.rs` (`If-None-Match`, `MAX_REQ_HEADER_VALUE_BYTES`, `HttpResponse`) | Duplicate `If-None-Match` headers were silently ignored; `MAX_REQ_HEADER_VALUE_BYTES = 1024` could trigger false-positive `413` on legitimate browser `Referer` URLs; lacked a helper for Merkle-verified custom `/404.html` responses. | Rejected duplicate `If-None-Match` (`400`), added bounded constant-time RFC 9110 §13.1.2 `if_none_match_matches` (`<= 16` tags, `rnet_asm::ct_eq_slice`), raised per-header cap to `4096` (bounded within `8192B` head cap), and added `HttpResponse::verified_with_status`. | `http_ingress::tests::if_none_match_and_verified_404_response` + `2000B` `Referer` test |
| **`FINDING-W4-5`** | **MED** | `SEC-APP-04` | `crates/rnet-stack/src/http_ingress.rs` (`read_header_block_bounded`) | Streaming reader waited until full header completion before rejecting bare `\r`, binary/TLS-on-plaintext probes (`0x16 0x03`), or oversized request lines (> 2 KiB), widening Slowloris & junk-stream dwell time. | Failed fast while streaming on byte 1 for any byte outside `{0x09, 0x0A, 0x0D, 0x20..=0x7E}`, immediately on bare `\r`/`\n`, and at `MAX_REQ_LINE_BYTES + 2` before reading 8 KiB. | `http_ingress::tests::*` (`CountingReader` byte-1 TLS, bare-CR & request-line abort proofs) |
| **`FINDING-W4-6`** | **HIGH** | `SEC-APP-04` | `crates/rnet-stack/src/site_runtime.rs` (`handle_http_client`, `run_gateway_http_accept_loop`) | **10-hour 1-byte dribble-Slowloris bypass & blocking accept-loop `503`:** Per-`read()` `SO_RCVTIMEO` reset on every single trickled byte, letting 64 connections pin all `MAX_GATEWAY_CONNS` slots for >10 hours; accept-loop `503` switched to blocking I/O (stallable by zero-window TCP clients). | Wrapped `&TcpStream` in a strict wall-clock `DeadlineReader` tightening `SO_RCVTIMEO` to remaining deadline on every read and aborting immediately on expiry; kept accept-loop `max_conns` `503` strictly non-blocking with pre-serialized `header_policy` + `Shutdown::Write` + drain across all error paths. | `tests/site_gateway_gates.rs` (1-byte-every-150ms dribble-Slowloris cutoff + `max_conns` `503` proofs) |
| **`FINDING-W4-7`** | **HIGH** | `SEC-APP-04`, `SEC-CORE-04` | `crates/rnet-stack/src/site_runtime.rs` (`push_bounded_frame`, `GatewayMerkleAssembler`, `process_origin_site_request`) | **Silent Merkle stream truncation & unbounded aggregate gateway in-flight RAM:** `push_bounded_frame` silently dropped tail chunks past `MAX_ORIGIN_OUTBOUND_FRAMES (1024)` causing hanging streams; gateway had no aggregate byte cap across 64 concurrent in-flight fetches; L7 origin `GET`/`HEAD` did not reject non-empty bodies. | Raised `MAX_ORIGIN_OUTBOUND_FRAMES = 4096` with **atomic all-or-nothing enqueue** (+ reserved `503` error headroom); enforced aggregate `MAX_GATEWAY_INFLIGHT_BYTES = 32 MiB` before allocating `GatewayMerkleAssembler`; rejected non-empty `req.body` on L7 `GET`/`HEAD` (`400`). | `tests/site_gateway_gates.rs` |
| **`FINDING-W4-8`** | **MED** | `SEC-CORE-06` | `crates/rnet-stack/src/site_runtime.rs` (`encode_cap_push_payload`, `LocalEpochState`, `Origin/GatewayActiveSession`) | Serialized bearer `CapabilityToken` frames (`encode_cap_push_payload`, `req_frame.encode()`) and session salt/binding buffers (`salt_share`, `combined_salt`, `session_binding`) were stored in plain `Vec<u8>`/`[u8; 32]` without `Drop` zeroization. | Wrapped serialized capability buffers in `ZeroizingBytes`, wrapped `salt_share`/`combined_salt` in `SecretBytes<32>`, and added `Drop` `rnet_asm::secure_zero` for `session_binding` on both `OriginActiveSession` and `GatewayActiveSession`. | `tests/site_gateway_gates.rs` + static audit verification |
| **`FINDING-W4-9`** | **MED** | `SEC-ALL-03`, `SEC-STACK-04` | `crates/rnet-stack/src/site_runtime.rs` (`SiteGatewayConfig::validate`), `deploy/systemd/*.service` | Invalid/CRLF `--csp`/`--permissions-policy`/`--referrer-policy` CLI flags passed startup validation and silently failed every runtime response; systemd templates lacked kernel/cgroup/namespace/UMask sandboxing. | `SiteGatewayConfig::validate()` now dry-runs `write_http_response` at startup (failing closed on CRLF/forbidden headers); hardened `deploy/systemd/rnet-site-{origin,gateway}.service` with `ProtectKernel*`, `ProtectControlGroups`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `SystemCallArchitectures=native`, and `UMask=0077`. | `tests/site_gateway_gates.rs` (startup header-policy rejection proof) |

### 5.1 Pre-Publish OPSEC Audit (`redteam-2`)

All 77+ tracked repository files (and the clean squashed release history) were audited independently to verify:
- **0** private/RFC 1918 LAN IPs, VPN addresses, SSH usernames, internal machine hostnames, local user paths, internal service names, or production ports (`RFC 5737` documentation IPs `192.0.2.x` / `198.51.100.x` and generic `example.com` / `User=rnet` / `/srv/example-site` templates used throughout).
- **0** hardcoded secrets, PEM blocks, private keys, or non-test `from_seed` calls across all 7 crates' production `src/` files.
- Full canonical FSF `GPL-3.0-only` `LICENSE` and strict `.gitignore` (`*.key`, `*.pem`, `*.tmp`, `*.secret`, `*.pub`, `.env*`).
