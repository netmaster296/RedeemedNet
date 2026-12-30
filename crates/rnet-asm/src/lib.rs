//! Hand-written x86_64 inline-assembly hot-path kernels and lock-free SPSC
//! packet ring buffer for RedeemedNet.
//!
//! When built with `--no-default-features`, this entire crate enforces
//! `#![forbid(unsafe_code)]` and executes bit-identical pure-safe Rust
//! fallbacks. Every x86_64 assembly kernel obeys strict Win64 MSVC + Linux
//! System V ABI discipline:
//!
//! - Uses ONLY volatile vector registers `ymm0..ymm4`/`xmm0..xmm4` (never
//!   touches Win64 callee-saved `xmm6..xmm15`/`ymm6..ymm15`).
//! - Guards every AVX2 and SSE4.2 dispatch behind runtime CPUID checks
//!   (`std::arch::is_x86_feature_detected!`).
//! - Emits `vzeroupper` on every exit path of every AVX2 block.
//! - Guarantees zero out-of-bounds reads on vector or overlapping tail loads.
//! - Verified bit-for-bit against exported scalar reference implementations.

#![cfg_attr(not(feature = "asm-accel"), forbid(unsafe_code))]

pub mod ring;
pub use ring::{
    PacketRingConsumer, PacketRingProducer, RingError, SpscPacketRing, MAX_RING_CAPACITY,
    MAX_RING_PACKET_LEN,
};

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
use core::arch::asm;
use core::cmp::Ordering;
use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering as AtomicOrdering};

// =========================================================================
// 0. Runtime CPUID Feature Detection
// =========================================================================

/// Detected x86_64 ISA extensions relevant to `rnet-asm` acceleration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuFeatures {
    pub avx2: bool,
    pub sse42: bool,
    pub asm_enabled: bool,
}

/// Query runtime CPUID features (returns all-false for ASM features when built
/// with `--no-default-features` or on non-x86_64 targets).
pub fn cpu_features() -> CpuFeatures {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        CpuFeatures {
            avx2: std::arch::is_x86_feature_detected!("avx2"),
            sse42: std::arch::is_x86_feature_detected!("sse4.2"),
            asm_enabled: true,
        }
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        CpuFeatures {
            avx2: false,
            sse42: false,
            asm_enabled: false,
        }
    }
}

/// Human-readable description of the active execution backend.
pub fn active_backend() -> &'static str {
    let f = cpu_features();
    if f.asm_enabled && f.avx2 && f.sse42 {
        "x86_64-asm (AVX2 XOR/LPM + M127 MUL/ADC + SSE4.2 CRC32C + CT-EQ + RDTSC)"
    } else if f.asm_enabled && f.sse42 {
        "x86_64-asm (SSE2 + M127 MUL/ADC + SSE4.2 CRC32C + CT-EQ + RDTSC)"
    } else if f.asm_enabled {
        "x86_64-asm (SSE2 + M127 MUL/ADC + CT-EQ + RDTSC)"
    } else {
        "pure-rust-safe (forbid(unsafe_code))"
    }
}

// =========================================================================
// 1. Mersenne Prime Field F_{2^127 - 1} Wegman-Carter Universal-Hash MAC
// =========================================================================

/// Mersenne prime modulus $p = 2^{127} - 1$.
pub const M127: u128 = (1u128 << 127) - 1;

/// Branchless final reduction for `x < 2 * M127` into `[0, M127 - 1]`.
#[inline(always)]
fn m127_final_reduce(x: u128) -> u128 {
    let sub = x.wrapping_sub(M127);
    let mask = (sub >> 127).wrapping_neg(); // 0 if x >= M127, u128::MAX if x < M127
    (x & mask) | (sub & !mask)
}

/// Branchless canonical reduction of any `u128` into `[0, M127 - 1]`.
#[inline(always)]
fn m127_reduce_u128(x: u128) -> u128 {
    let fold = (x & M127) + (x >> 127);
    m127_final_reduce(fold)
}

#[inline(always)]
fn m127_reduce_add(a: u128, b: u128) -> u128 {
    let s = a + b;
    let fold = (s & M127) + (s >> 127);
    m127_final_reduce(fold)
}

/// Pure-safe scalar reference multiplier over $\mathbb{F}_{2^{127} - 1}$.
pub fn m127_mul_scalar(a: u128, b: u128) -> u128 {
    let a = m127_reduce_u128(a);
    let b = m127_reduce_u128(b);
    let a0 = a as u64 as u128;
    let a1 = (a >> 64) as u64 as u128;
    let b0 = b as u64 as u128;
    let b1 = (b >> 64) as u64 as u128;

    let p0 = a0 * b0;
    let p1 = a0 * b1;
    let p2 = a1 * b0;
    let p3 = a1 * b1;

    let mid = p1 + p2; // < 2^128 since a1, b1 < 2^63
    let lo_w0 = p0 as u64;
    let (lo_w1, c1) = ((p0 >> 64) as u64).overflowing_add(mid as u64);
    let (hi_w0, c2) = (p3 as u64).overflowing_add((mid >> 64) as u64);
    let (hi_w0, c3) = hi_w0.overflowing_add(c1 as u64);
    let hi_w1 = (p3 >> 64) as u64 + c2 as u64 + c3 as u64;

    let low = (lo_w0 as u128) | (((lo_w1 & 0x7FFF_FFFF_FFFF_FFFF) as u128) << 64);
    let h0 = (hi_w0 << 1) | (lo_w1 >> 63);
    let h1 = (hi_w1 << 1) | (hi_w0 >> 63);
    let high = (h0 as u128) | ((h1 as u128) << 64);
    m127_reduce_add(low, high)
}

/// Hand-written x86_64 register-resident $\mathbb{F}_{2^{127} - 1}$ field
/// multiplier using baseline x86_64 `mul`/`add`/`adc`/`shld`/`btr`.
#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
pub fn m127_mul_asm(a: u128, b: u128) -> u128 {
    let a = m127_reduce_u128(a);
    let b = m127_reduce_u128(b);
    let aw: [u64; 2] = [a as u64, (a >> 64) as u64];
    let bw: [u64; 2] = [b as u64, (b >> 64) as u64];
    let lo: u64;
    let hi: u64;
    // SAFETY: `aw` and `bw` are valid 16-byte stack arrays; only GP registers
    // declared as clobbers/outputs are written; EFLAGS is implicitly clobbered.
    unsafe {
        asm!(
            "mov  rax, qword ptr [{ap}]",
            "mul  qword ptr [{bp}]",
            "mov  r8, rax",
            "mov  r9, rdx",
            "xor  r10, r10",
            "xor  r11, r11",
            "mov  rax, qword ptr [{ap}]",
            "mul  qword ptr [{bp} + 8]",
            "add  r9, rax",
            "adc  r10, rdx",
            "adc  r11, 0",
            "mov  rax, qword ptr [{ap} + 8]",
            "mul  qword ptr [{bp}]",
            "add  r9, rax",
            "adc  r10, rdx",
            "adc  r11, 0",
            "mov  rax, qword ptr [{ap} + 8]",
            "mul  qword ptr [{bp} + 8]",
            "add  r10, rax",
            "adc  r11, rdx",
            "shld r11, r10, 1",
            "shld r10, r9, 1",
            "btr  r9, 63",
            "add  r8, r10",
            "adc  r9, r11",
            "mov  rax, r9",
            "shr  rax, 63",
            "btr  r9, 63",
            "add  r8, rax",
            "adc  r9, 0",
            ap = in(reg) aw.as_ptr(),
            bp = in(reg) bw.as_ptr(),
            out("rax") _,
            out("rdx") _,
            out("r8") lo,
            out("r9") hi,
            out("r10") _,
            out("r11") _,
            options(readonly, nostack)
        );
    }
    let res = (lo as u128) | ((hi as u128) << 64);
    m127_final_reduce(res)
}

/// Multiply two elements in $\mathbb{F}_{2^{127} - 1}$.
#[inline(always)]
pub fn m127_mul(a: u128, b: u128) -> u128 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        m127_mul_asm(a, b)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        m127_mul_scalar(a, b)
    }
}

/// Pure-safe scalar reference 128-bit Wegman-Carter MAC over $\mathbb{F}_{2^{127} - 1}$.
///
/// SECURITY: Callers MUST supply a fresh, unique 16-byte one-time `pad` for
/// every distinct message authenticated under the same evaluation key `key_r`.
pub fn wc_mac_m127_scalar(key_r: &[u8; 16], pad: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let r = m127_reduce_u128(u128::from_le_bytes(*key_r) & M127);
    let mut acc: u128 = 0;
    for chunk in msg.chunks(15) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 0x01; // domain pad prevents trailing-zero collision
        let m = u128::from_le_bytes(blk);
        acc = m127_mul_scalar(m127_reduce_add(acc, m), r);
    }
    let len_blk = (msg.len() as u128) | (1u128 << 120);
    acc = m127_mul_scalar(m127_reduce_add(acc, len_blk), r);
    let p = u128::from_le_bytes(*pad);
    (acc ^ p).to_le_bytes()
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
unsafe fn wc_mac_m127_blocks_asm(ptr: *const u8, blocks: usize, r0: u64, r1: u64) -> u128 {
    if blocks == 0 {
        return 0;
    }
    let mut acc0: u64 = 0;
    let mut acc1: u64 = 0;
    // SAFETY: Caller proves `blocks * 15 <= msg.len()`. For block `k` in
    // `0..blocks`, the two loads read `[ptr + 15*k .. ptr + 15*k + 8)` and
    // `[ptr + 15*k + 7 .. ptr + 15*k + 15)` — max byte read is `15*blocks - 1 < msg.len()`.
    asm!(
        "2:",
        "mov  rax, qword ptr [{ptr} + 7]",
        "shr  rax, 8",
        "bts  rax, 56",
        "add  r8, qword ptr [{ptr}]",
        "adc  r9, rax",
        "mov  rax, r9",
        "shr  rax, 63",
        "btr  r9, 63",
        "add  r8, rax",
        "adc  r9, 0",
        "mov  {a0}, r8",
        "mov  {a1}, r9",
        "mov  rax, {a0}",
        "mul  {r0}",
        "mov  r8, rax",
        "mov  r9, rdx",
        "xor  r10, r10",
        "xor  r11, r11",
        "mov  rax, {a0}",
        "mul  {r1}",
        "add  r9, rax",
        "adc  r10, rdx",
        "adc  r11, 0",
        "mov  rax, {a1}",
        "mul  {r0}",
        "add  r9, rax",
        "adc  r10, rdx",
        "adc  r11, 0",
        "mov  rax, {a1}",
        "mul  {r1}",
        "add  r10, rax",
        "adc  r11, rdx",
        "shld r11, r10, 1",
        "shld r10, r9, 1",
        "btr  r9, 63",
        "add  r8, r10",
        "adc  r9, r11",
        "mov  rax, r9",
        "shr  rax, 63",
        "btr  r9, 63",
        "add  r8, rax",
        "adc  r9, 0",
        "add  {ptr}, 15",
        "dec  {cnt}",
        "jnz  2b",
        ptr = inout(reg) ptr => _,
        cnt = inout(reg) blocks => _,
        r0 = in(reg) r0,
        r1 = in(reg) r1,
        a0 = out(reg) _,
        a1 = out(reg) _,
        inout("r8") acc0,
        inout("r9") acc1,
        out("rax") _,
        out("rdx") _,
        out("r10") _,
        out("r11") _,
        options(readonly, nostack)
    );
    let res = (acc0 as u128) | ((acc1 as u128) << 64);
    m127_final_reduce(res)
}

/// Compute a 128-bit Wegman-Carter polynomial universal-hash MAC over
/// $\mathbb{F}_{2^{127} - 1}$ using the register-resident x86_64 ASM loop
/// (or bit-identical pure-safe scalar fallback).
///
/// SECURITY: `pad` MUST be a fresh, per-message one-time pad never reused
/// under the same `key_r`.
pub fn wc_mac_m127(key_r: &[u8; 16], pad: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let r = m127_reduce_u128(u128::from_le_bytes(*key_r) & M127);
    let mut acc: u128 = 0;
    #[allow(unused_mut)]
    let mut offset = 0usize;

    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let full_blocks = msg.len() / 15;
        if full_blocks > 0 {
            // SAFETY: `full_blocks * 15 <= msg.len()`, so every 8-byte load at
            // `ptr + 15*k` and `ptr + 15*k + 7` stays strictly inside `msg`.
            acc = unsafe {
                wc_mac_m127_blocks_asm(msg.as_ptr(), full_blocks, r as u64, (r >> 64) as u64)
            };
            offset = full_blocks * 15;
        }
    }

    for chunk in msg[offset..].chunks(15) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 0x01;
        let m = u128::from_le_bytes(blk);
        acc = m127_mul(m127_reduce_add(acc, m), r);
    }
    let len_blk = (msg.len() as u128) | (1u128 << 120);
    acc = m127_mul(m127_reduce_add(acc, len_blk), r);
    let p = u128::from_le_bytes(*pad);
    (acc ^ p).to_le_bytes()
}

// =========================================================================
// 2. SSE4.2 Hardware CRC32C (Castagnoli)
// =========================================================================

/// Pure-safe scalar reference CRC32C (Castagnoli polynomial `0x82F6_3B78`).
pub fn crc32c_scalar(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(data: &[u8]) -> u32 {
    let mut crc: u64 = !0u32 as u64;
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let word = u64::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        asm!(
            "crc32 {crc:r}, {word:r}",
            crc = inout(reg) crc,
            word = in(reg) word,
            options(pure, nomem, nostack)
        );
        i += 8;
    }
    while i < data.len() {
        let byte = data[i];
        asm!(
            "crc32 {crc:e}, {byte}",
            crc = inout(reg) crc,
            byte = in(reg_byte) byte,
            options(pure, nomem, nostack)
        );
        i += 1;
    }
    !(crc as u32)
}

/// Hardware-accelerated SSE4.2 CRC32C with runtime CPUID detection and
/// bit-identical pure-safe scalar fallback.
pub fn crc32c(data: &[u8]) -> u32 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            // SAFETY: Guarded by runtime SSE4.2 CPUID check.
            return unsafe { crc32c_sse42(data) };
        }
    }
    crc32c_scalar(data)
}

// =========================================================================
// 3. Branchless Constant-Time Equality (`ct_eq_16`, `ct_eq_32`, `ct_eq_slice`)
// =========================================================================

/// Pure-safe branchless constant-time 16-byte equality check.
#[inline(never)]
pub fn ct_eq_16_scalar(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut acc = 0u8;
    for i in 0..16 {
        acc |= a[i] ^ b[i];
    }
    black_box(acc) == 0
}

/// Pure-safe branchless constant-time 32-byte equality check.
#[inline(never)]
pub fn ct_eq_32_scalar(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for i in 0..32 {
        acc |= a[i] ^ b[i];
    }
    black_box(acc) == 0
}

/// Branchless constant-time 16-byte equality check (`xor`/`or`/`test`/`sete` on x86_64).
#[inline(never)]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let eq: u8;
        // SAFETY: `a` and `b` are valid 16-byte references; zero branches or
        // secret-dependent memory accesses.
        unsafe {
            asm!(
                "mov  {t0}, qword ptr [{pa}]",
                "xor  {t0}, qword ptr [{pb}]",
                "mov  {t1}, qword ptr [{pa} + 8]",
                "xor  {t1}, qword ptr [{pb} + 8]",
                "or   {t0}, {t1}",
                "test {t0}, {t0}",
                "sete {res}",
                pa = in(reg) a.as_ptr(),
                pb = in(reg) b.as_ptr(),
                t0 = out(reg) _,
                t1 = out(reg) _,
                res = out(reg_byte) eq,
                options(readonly, nostack)
            );
        }
        eq != 0
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        ct_eq_16_scalar(a, b)
    }
}

/// Branchless constant-time 32-byte equality check (`xor`/`or`/`test`/`sete` on x86_64).
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let eq: u8;
        // SAFETY: `a` and `b` are valid 32-byte references; zero branches or
        // secret-dependent memory accesses.
        unsafe {
            asm!(
                "mov  {acc}, qword ptr [{pa}]",
                "xor  {acc}, qword ptr [{pb}]",
                "mov  {tmp}, qword ptr [{pa} + 8]",
                "xor  {tmp}, qword ptr [{pb} + 8]",
                "or   {acc}, {tmp}",
                "mov  {tmp}, qword ptr [{pa} + 16]",
                "xor  {tmp}, qword ptr [{pb} + 16]",
                "or   {acc}, {tmp}",
                "mov  {tmp}, qword ptr [{pa} + 24]",
                "xor  {tmp}, qword ptr [{pb} + 24]",
                "or   {acc}, {tmp}",
                "test {acc}, {acc}",
                "sete {res}",
                pa = in(reg) a.as_ptr(),
                pb = in(reg) b.as_ptr(),
                acc = out(reg) _,
                tmp = out(reg) _,
                res = out(reg_byte) eq,
                options(readonly, nostack)
            );
        }
        eq != 0
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        ct_eq_32_scalar(a, b)
    }
}

/// Constant-time equality over arbitrary equal-length slices (returns `false`
/// immediately if lengths differ, otherwise scans every byte without branching
/// on content).
#[inline(never)]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    black_box(acc) == 0
}

// =========================================================================
// 4. Non-Elidable Secret Zeroization & Serialized Cycle Counter
// =========================================================================

/// Zeroize `buf` in a way the optimizing compiler cannot dead-store-eliminate.
///
/// - On x86_64 with `asm-accel`: `cld; rep stosb` (opaque memory-writing asm)
///   followed by `compiler_fence(Ordering::SeqCst)`.
/// - Pure-safe fallback: writes `black_box(0u8)` to every byte, observes the
///   slice through `black_box`, and executes `compiler_fence(Ordering::SeqCst)`.
#[inline(never)]
pub fn secure_zero(buf: &mut [u8]) {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if !buf.is_empty() {
            // SAFETY: `buf.as_mut_ptr()` is uniquely borrowed for `buf.len()`
            // bytes; `cld` guarantees forward fill; neither `pure`, `readonly`,
            // nor `nomem` is set so LLVM cannot elide the store.
            unsafe {
                asm!(
                    "cld",
                    "rep stosb",
                    inout("rdi") buf.as_mut_ptr() => _,
                    inout("rcx") buf.len() => _,
                    in("al") 0u8,
                    options(nostack)
                );
            }
        }
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        for b in buf.iter_mut() {
            *b = black_box(0u8);
        }
        black_box(buf);
    }
    compiler_fence(AtomicOrdering::SeqCst);
}

/// Serialized CPU cycle counter using baseline SSE2 `lfence; rdtsc` on x86_64.
/// Returns `0` when built with `--no-default-features` or on non-x86_64.
#[inline(always)]
pub fn rdtsc_serialized() -> u64 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let lo: u32;
        let hi: u32;
        // SAFETY: `lfence` and `rdtsc` are baseline x86_64 (SSE2) instructions.
        unsafe {
            asm!(
                "lfence",
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack)
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        0
    }
}

// =========================================================================
// 5. AVX2 XOR-Distance & Prefix-Bitscan (Kademlia DHT & 256-bit LPM Trie)
// =========================================================================

/// Pure-safe scalar 256-bit XOR distance between two 32-byte IDs.
pub fn xor_distance_32_scalar(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn xor_distance_32_avx2(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // SAFETY: Exact 32-byte arrays; uses only volatile `ymm0` and emits `vzeroupper`.
    asm!(
        "vmovdqu ymm0, ymmword ptr [{pa}]",
        "vpxor   ymm0, ymm0, ymmword ptr [{pb}]",
        "vmovdqu ymmword ptr [{pout}], ymm0",
        "vzeroupper",
        pa = in(reg) a.as_ptr(),
        pb = in(reg) b.as_ptr(),
        pout = in(reg) out.as_mut_ptr(),
        out("ymm0") _,
        options(nostack)
    );
    out
}

/// Compute 256-bit XOR distance `a ^ b` using AVX2 when available, with
/// bit-identical pure-safe scalar fallback.
pub fn xor_distance_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Guarded by runtime AVX2 CPUID check.
            return unsafe { xor_distance_32_avx2(a, b) };
        }
    }
    xor_distance_32_scalar(a, b)
}

/// Pure-safe scalar byte-slice XOR (`out[i] = a[i] ^ b[i]` for `0..min_len`).
/// Returns the number of bytes written.
pub fn xor_slice_scalar(a: &[u8], b: &[u8], out: &mut [u8]) -> usize {
    let n = a.len().min(b.len()).min(out.len());
    for i in 0..n {
        out[i] = a[i] ^ b[i];
    }
    n
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn xor_slice_avx2(a: &[u8], b: &[u8], out: &mut [u8]) -> usize {
    let n = a.len().min(b.len()).min(out.len());
    let mut i = 0usize;
    while i + 32 <= n {
        // SAFETY: `i + 32 <= n <= min(a.len(), b.len(), out.len())`; zero OOB
        // access; uses only volatile `ymm0` and emits `vzeroupper`.
        asm!(
            "vmovdqu ymm0, ymmword ptr [{pa}]",
            "vpxor   ymm0, ymm0, ymmword ptr [{pb}]",
            "vmovdqu ymmword ptr [{pout}], ymm0",
            "vzeroupper",
            pa = in(reg) a.as_ptr().add(i),
            pb = in(reg) b.as_ptr().add(i),
            pout = in(reg) out.as_mut_ptr().add(i),
            out("ymm0") _,
            options(nostack)
        );
        i += 32;
    }
    while i < n {
        out[i] = a[i] ^ b[i];
        i += 1;
    }
    n
}

/// AVX2-accelerated bounds-safe slice XOR (`out[i] = a[i] ^ b[i]` for
/// `0..min(a.len(), b.len(), out.len())`). Never reads past any slice tail.
pub fn xor_slice(a: &[u8], b: &[u8], out: &mut [u8]) -> usize {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Guarded by runtime AVX2 CPUID check.
            return unsafe { xor_slice_avx2(a, b, out) };
        }
    }
    xor_slice_scalar(a, b, out)
}

/// Pure-safe scalar MSB-first common prefix bit length (`0..=256`) between two
/// 32-byte identifiers (for Kademlia DHT buckets and 256-bit LPM tries).
pub fn common_prefix_len_32_scalar(a: &[u8; 32], b: &[u8; 32]) -> u32 {
    for i in 0..32 {
        let diff = a[i] ^ b[i];
        if diff != 0 {
            return (i as u32) * 8 + diff.leading_zeros();
        }
    }
    256
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[inline(always)]
fn bsf32_nonzero(val: u32) -> u32 {
    let idx: u32;
    // SAFETY: Caller guarantees `val != 0`; `bsf` is baseline x86_64.
    unsafe {
        asm!(
            "bsf {out:e}, {inp:e}",
            inp = in(reg) val,
            out = lateout(reg) idx,
            options(pure, nomem, nostack)
        );
    }
    idx
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn common_prefix_len_32_avx2(a: &[u8; 32], b: &[u8; 32]) -> u32 {
    let eq_mask: u32;
    // SAFETY: Exact 32-byte references; uses ONLY volatile `ymm0`, `ymm1` and
    // executes `vzeroupper` before returning.
    asm!(
        "vmovdqu   ymm0, ymmword ptr [{pa}]",
        "vpxor     ymm0, ymm0, ymmword ptr [{pb}]",
        "vpxor     ymm1, ymm1, ymm1",
        "vpcmpeqb  ymm0, ymm0, ymm1",
        "vpmovmskb {mask:e}, ymm0",
        "vzeroupper",
        pa = in(reg) a.as_ptr(),
        pb = in(reg) b.as_ptr(),
        mask = out(reg) eq_mask,
        out("ymm0") _,
        out("ymm1") _,
        options(readonly, nostack)
    );
    let diff_mask = !eq_mask;
    if diff_mask == 0 {
        return 256;
    }
    let byte_idx = bsf32_nonzero(diff_mask) as usize;
    let diff = a[byte_idx] ^ b[byte_idx];
    (byte_idx as u32) * 8 + diff.leading_zeros()
}

/// Compute the MSB-first common prefix bit length (`0..=256`) of two 32-byte
/// identifiers using AVX2 `vpxor`/`vpcmpeqb`/`vpmovmskb` + `bsf` when
/// available, with bit-identical pure-safe scalar fallback.
pub fn common_prefix_len_32(a: &[u8; 32], b: &[u8; 32]) -> u32 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Guarded by runtime AVX2 CPUID check.
            return unsafe { common_prefix_len_32_avx2(a, b) };
        }
    }
    common_prefix_len_32_scalar(a, b)
}

/// Compute the classic Kademlia k-bucket index `floor(log2(local ^ remote))`
/// in `0..=255` (`255` = farthest / 0 matching leading bits, `0` = closest /
/// 255 matching leading bits). Returns `None` if `local == remote`.
#[inline]
pub fn kademlia_bucket_index(local: &[u8; 32], remote: &[u8; 32]) -> Option<u8> {
    let cpl = common_prefix_len_32(local, remote);
    if cpl >= 256 {
        None
    } else {
        Some((255 - cpl) as u8)
    }
}

/// Extract MSB-first bit `bit_index` (`0..256`) from a 32-byte identifier for
/// radix/LPM trie traversal. Returns `None` if `bit_index >= 256`.
#[inline]
pub fn prefix_bit_32(id: &[u8; 32], bit_index: u32) -> Option<bool> {
    if bit_index >= 256 {
        return None;
    }
    let byte = id[(bit_index >> 3) as usize];
    let shift = 7 - (bit_index & 7);
    Some(((byte >> shift) & 1) != 0)
}

/// Compare two candidate IDs `a` and `b` by their XOR distance to `target`
/// (`Ordering::Less` means `a` is strictly closer to `target` than `b`).
#[inline]
pub fn xor_distance_cmp(target: &[u8; 32], a: &[u8; 32], b: &[u8; 32]) -> Ordering {
    let da = xor_distance_32(target, a);
    let db = xor_distance_32(target, b);
    da.cmp(&db)
}

/// Longest Prefix Match (LPM) scan over a slice of `(prefix_bytes, prefix_len)`
/// entries (`prefix_len` in `0..=256`; entries with `prefix_len > 256` are
/// ignored). Returns the index of the matching entry with the greatest
/// `prefix_len` (breaking ties by lowest index).
pub fn lpm_match_batch_32(target: &[u8; 32], prefixes: &[([u8; 32], u16)]) -> Option<usize> {
    let mut best: Option<(usize, u16)> = None;
    for (idx, (prefix, plen)) in prefixes.iter().enumerate() {
        if *plen > 256 {
            continue;
        }
        let cpl = common_prefix_len_32(target, prefix);
        if cpl >= *plen as u32 {
            match best {
                None => best = Some((idx, *plen)),
                Some((_, best_len)) if *plen > best_len => best = Some((idx, *plen)),
                _ => {}
            }
        }
    }
    best.map(|(idx, _)| idx)
}

// =========================================================================
// Tests (Differential Parity, Bounds Safety, CT, Zeroize, SPSC Ring)
// =========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn xorshift64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn sec_asm_07_m127_mul_and_wc_mac_edge_and_random_parity() {
        let edges = [
            0u128,
            1,
            2,
            M127 - 2,
            M127 - 1,
            M127,
            M127 + 1,
            (1u128 << 64) - 1,
            1u128 << 64,
            1u128 << 126,
            u128::MAX - 1,
            u128::MAX,
        ];
        for &a in &edges {
            for &b in &edges {
                let got = m127_mul(a, b);
                let want = m127_mul_scalar(a, b);
                assert_eq!(got, want, "m127_mul mismatch for a={a:#x} b={b:#x}");
                assert!(got < M127, "result not canonically reduced");
            }
        }

        let mut st = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..1000 {
            let a = ((xorshift64(&mut st) as u128) << 64) | (xorshift64(&mut st) as u128);
            let b = ((xorshift64(&mut st) as u128) << 64) | (xorshift64(&mut st) as u128);
            assert_eq!(m127_mul(a, b), m127_mul_scalar(a, b));
        }

        // Test edge evaluation keys including r == 0 and r == M127 (all 0xFF)
        let keys: [[u8; 16]; 4] = [
            [0x00; 16],
            [0xFF; 16],
            [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x3F],
        ];
        let pad = [0xA5, 0x5A, 0x13, 0x37, 0xC0, 0xDE, 0xFA, 0xCE, 1, 2, 3, 4, 5, 6, 7, 8];

        // SEC-ASM-02: lengths 0..=129 AND unaligned sub-slices &buf[1..n]
        let backing: Vec<u8> = (0..260).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        for key in &keys {
            for len in 0..=129usize {
                let slice = &backing[..len];
                assert_eq!(
                    wc_mac_m127(key, &pad, slice),
                    wc_mac_m127_scalar(key, &pad, slice),
                    "wc_mac_m127 mismatch at len={len}"
                );
                let unaligned = &backing[1..1 + len];
                assert_eq!(
                    wc_mac_m127(key, &pad, unaligned),
                    wc_mac_m127_scalar(key, &pad, unaligned),
                    "wc_mac_m127 unaligned mismatch at len={len}"
                );
            }
        }
    }

    #[test]
    fn sec_asm_02_crc32c_and_avx2_xor_slice_bounds_and_parity() {
        // RFC 3720 / iSCSI canonical check vector
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_scalar(b"123456789"), 0xE306_9283);

        let a: Vec<u8> = (0..200).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
        let b: Vec<u8> = (0..200).map(|i| ((i * 91 + 5) & 0xFF) as u8).collect();

        for len in 0..=129usize {
            assert_eq!(crc32c(&a[..len]), crc32c_scalar(&a[..len]));
            assert_eq!(crc32c(&a[1..1 + len]), crc32c_scalar(&a[1..1 + len]));

            let mut out_asm = vec![0xCCu8; len + 3];
            let mut out_ref = vec![0xCCu8; len + 3];
            let w1 = xor_slice(&a[1..1 + len], &b[3..3 + len], &mut out_asm[1..1 + len]);
            let w2 = xor_slice_scalar(&a[1..1 + len], &b[3..3 + len], &mut out_ref[1..1 + len]);
            assert_eq!(w1, len);
            assert_eq!(w2, len);
            // Guard bytes before and after the slice must be untouched (zero OOB write)
            assert_eq!(out_asm, out_ref);
            assert_eq!(out_asm[0], 0xCC);
            assert_eq!(out_asm[1 + len], 0xCC);
        }
    }

    #[test]
    fn sec_asm_05_ct_eq_single_bit_flips_every_offset() {
        let base16 = [0x5Au8; 16];
        assert!(ct_eq_16(&base16, &base16));
        assert!(ct_eq_16_scalar(&base16, &base16));
        for byte_idx in 0..16 {
            for bit in 0..8 {
                let mut mutated = base16;
                mutated[byte_idx] ^= 1u8 << bit;
                assert!(!ct_eq_16(&base16, &mutated), "ct_eq_16 missed flip at ({byte_idx},{bit})");
                assert!(!ct_eq_16_scalar(&base16, &mutated));
            }
        }

        let base32 = [0xA5u8; 32];
        assert!(ct_eq_32(&base32, &base32));
        assert!(ct_eq_32_scalar(&base32, &base32));
        for byte_idx in 0..32 {
            for bit in 0..8 {
                let mut mutated = base32;
                mutated[byte_idx] ^= 1u8 << bit;
                assert!(!ct_eq_32(&base32, &mutated), "ct_eq_32 missed flip at ({byte_idx},{bit})");
                assert!(!ct_eq_32_scalar(&base32, &mutated));
                assert!(!ct_eq_slice(&base32, &mutated));
            }
        }
        assert!(ct_eq_slice(&base32, &base32));
        assert!(!ct_eq_slice(&base32, &base16));
    }

    #[test]
    fn sec_asm_06_secure_zero_all_lengths_and_rdtsc_monotonic() {
        for len in [0usize, 1, 15, 16, 32, 64, 4096] {
            let mut buf = vec![0xDEu8; len];
            secure_zero(&mut buf);
            assert!(buf.iter().all(|&b| b == 0), "secure_zero failed at len={len}");
        }
        let t0 = rdtsc_serialized();
        let t1 = rdtsc_serialized();
        assert!(t0 <= t1);
        let _ = active_backend();
    }

    #[test]
    fn sec_asm_07_avx2_xor_distance_prefix_bitscan_kademlia_and_lpm() {
        let zero = [0u8; 32];
        let ones = [0xFFu8; 32];
        assert_eq!(xor_distance_32(&zero, &ones), ones);
        assert_eq!(xor_distance_32(&ones, &ones), zero);
        assert_eq!(common_prefix_len_32(&ones, &ones), 256);
        assert_eq!(kademlia_bucket_index(&ones, &ones), None);
        assert_eq!(common_prefix_len_32(&zero, &ones), 0);
        assert_eq!(kademlia_bucket_index(&zero, &ones), Some(255));

        // Single differing bit at EVERY bit position 0..256
        for bit_pos in 0..256u32 {
            let mut other = zero;
            other[(bit_pos / 8) as usize] = 1u8 << (7 - (bit_pos % 8));
            let cpl_asm = common_prefix_len_32(&zero, &other);
            let cpl_ref = common_prefix_len_32_scalar(&zero, &other);
            assert_eq!(cpl_asm, bit_pos, "CPL wrong at bit_pos={bit_pos}");
            assert_eq!(cpl_asm, cpl_ref);
            assert_eq!(kademlia_bucket_index(&zero, &other), Some((255 - bit_pos) as u8));
            assert_eq!(prefix_bit_32(&other, bit_pos), Some(true));
            if bit_pos > 0 {
                assert_eq!(prefix_bit_32(&other, bit_pos - 1), Some(false));
            }
        }
        assert_eq!(prefix_bit_32(&zero, 256), None);

        // Randomized 32-byte differential tests
        let mut st = 0x1234_5678_9ABC_DEF1u64;
        for _ in 0..500 {
            let mut a = [0u8; 32];
            let mut b = [0u8; 32];
            for i in 0..4 {
                a[i * 8..(i + 1) * 8].copy_from_slice(&xorshift64(&mut st).to_le_bytes());
                b[i * 8..(i + 1) * 8].copy_from_slice(&xorshift64(&mut st).to_le_bytes());
            }
            assert_eq!(xor_distance_32(&a, &b), xor_distance_32_scalar(&a, &b));
            assert_eq!(common_prefix_len_32(&a, &b), common_prefix_len_32_scalar(&a, &b));
        }

        // LPM batch matching & XOR distance ordering
        let target = [0xAB, 0xCD, 0xEF, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut p8 = [0u8; 32];
        p8[0] = 0xAB;
        let mut p20 = [0u8; 32];
        p20[0] = 0xAB;
        p20[1] = 0xCD;
        p20[2] = 0xE0;
        let prefixes = [
            ([0u8; 32], 0u16),     // default route /0
            (p8, 8u16),            // /8 match
            (p20, 20u16),          // /20 match (longest valid)
            (target, 257u16),      // invalid >256 ignored
        ];
        assert_eq!(lpm_match_batch_32(&target, &prefixes), Some(2));
        assert_eq!(xor_distance_cmp(&target, &p20, &p8), Ordering::Less);
    }

    #[test]
    fn sec_asm_07_spsc_packet_ring_bounded_lockfree_multithread() {
        assert!(matches!(
            SpscPacketRing::bounded(0, 64),
            Err(RingError::InvalidCapacity { .. })
        ));
        assert!(matches!(
            SpscPacketRing::bounded(4, 0),
            Err(RingError::InvalidPacketLimit { .. })
        ));

        let (mut tx, mut rx) = SpscPacketRing::bounded(4, 64).unwrap();
        assert_eq!(tx.capacity(), 4);
        assert!(rx.try_pop().is_none());

        // Fill exactly to capacity
        for i in 0u8..4 {
            tx.try_push(&[i; 10]).unwrap();
        }
        assert!(tx.is_full());
        // Full returns Err without overwriting or panicking
        let extra = vec![99u8; 10];
        let (err, returned) = tx.try_push_owned(extra.clone()).unwrap_err();
        assert_eq!(err, RingError::Full);
        assert_eq!(returned, extra);

        // Oversized packet rejected cleanly
        assert_eq!(
            tx.try_push(&[0u8; 65]),
            Err(RingError::PacketTooLarge { len: 65, max: 64 })
        );

        // FIFO order preserved
        for i in 0u8..4 {
            let mut out = Vec::new();
            let n = rx.try_pop_into_zeroing(&mut out).unwrap();
            assert_eq!(n, 10);
            assert_eq!(out, vec![i; 10]);
        }
        assert!(rx.is_empty());

        // Cross-thread stress test (10,000 variable-length packets)
        let (mut tx, mut rx) = SpscPacketRing::bounded(64, 256).unwrap();
        let producer = thread::spawn(move || {
            for seq in 0u32..10_000 {
                let len = (seq as usize % 200) + 4;
                let mut pkt = vec![(seq & 0xFF) as u8; len];
                pkt[..4].copy_from_slice(&seq.to_be_bytes());
                while tx.try_push(&pkt).is_err() {
                    thread::yield_now();
                }
            }
        });
        let consumer = thread::spawn(move || {
            let mut buf = Vec::with_capacity(256);
            for expected in 0u32..10_000 {
                while rx.try_pop_into(&mut buf).is_none() {
                    thread::yield_now();
                }
                let expected_len = (expected as usize % 200) + 4;
                assert_eq!(buf.len(), expected_len);
                let got_seq = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                assert_eq!(got_seq, expected);
                assert!(buf[4..].iter().all(|&b| b == (expected & 0xFF) as u8));
            }
        });
        producer.join().unwrap();
        consumer.join().unwrap();

        // Leaving items in the ring on Drop must drop and scrub cleanly
        let (mut tx, rx) = SpscPacketRing::bounded(4, 32).unwrap();
        tx.try_push(b"secret-in-ring").unwrap();
        drop(tx);
        drop(rx);
    }
}
