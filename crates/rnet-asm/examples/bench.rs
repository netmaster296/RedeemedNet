//! Release-mode microbenchmark comparing `rnet-asm` x86_64 ASM kernels against
//! their pure-safe scalar references and measuring lock-free SPSC ring throughput.

use std::hint::black_box;
use std::time::Instant;

use rnet_asm::{
    active_backend, common_prefix_len_32, common_prefix_len_32_scalar, cpu_features, crc32c,
    crc32c_scalar, ct_eq_32, rdtsc_serialized, secure_zero, wc_mac_m127, wc_mac_m127_scalar,
    xor_distance_32, xor_distance_32_scalar, SpscPacketRing,
};

fn main() {
    println!("Backend : {}", active_backend());
    println!("CPUID   : {:?}", cpu_features());

    // 1. Wegman-Carter M127 MAC (4 KiB payload)
    let key_r = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x3F];
    let pad = [0xA5u8; 16];
    let buf: Vec<u8> = (0..4096).map(|i| ((i * 73 + 11) & 0xFF) as u8).collect();
    let iters = 50_000usize;

    let t0 = Instant::now();
    let mut acc = [0u8; 16];
    for _ in 0..iters {
        acc = wc_mac_m127(black_box(&key_r), black_box(&pad), black_box(&buf));
    }
    let dt_asm = t0.elapsed();

    let t1 = Instant::now();
    let mut acc_s = [0u8; 16];
    for _ in 0..iters {
        acc_s = wc_mac_m127_scalar(black_box(&key_r), black_box(&pad), black_box(&buf));
    }
    let dt_sca = t1.elapsed();
    assert_eq!(acc, acc_s);
    let bytes = (iters * buf.len()) as f64;
    println!(
        "wc_mac_m127 (4 KiB): ASM {:.2} GB/s vs Scalar {:.2} GB/s ({:.2}x)",
        bytes / dt_asm.as_secs_f64() / 1e9,
        bytes / dt_sca.as_secs_f64() / 1e9,
        dt_sca.as_secs_f64() / dt_asm.as_secs_f64(),
    );

    // 2. SSE4.2 CRC32C (4 KiB payload)
    let t0 = Instant::now();
    let mut c_asm = 0u32;
    for _ in 0..iters {
        c_asm ^= crc32c(black_box(&buf));
    }
    let dt_asm = t0.elapsed();

    let t1 = Instant::now();
    let mut c_sca = 0u32;
    for _ in 0..iters {
        c_sca ^= crc32c_scalar(black_box(&buf));
    }
    let dt_sca = t1.elapsed();
    assert_eq!(c_asm, c_sca);
    println!(
        "crc32c      (4 KiB): ASM {:.2} GB/s vs Scalar {:.2} GB/s ({:.2}x)",
        bytes / dt_asm.as_secs_f64() / 1e9,
        bytes / dt_sca.as_secs_f64() / 1e9,
        dt_sca.as_secs_f64() / dt_asm.as_secs_f64(),
    );

    // 3. AVX2 XOR-distance + Prefix-Bitscan (Kademlia / LPM)
    let a = [0xAAu8; 32];
    let mut b = [0xAAu8; 32];
    b[23] ^= 0x04;
    let ops = 5_000_000usize;

    let cyc0 = rdtsc_serialized();
    let t0 = Instant::now();
    let mut sum_asm = 0u64;
    for _ in 0..ops {
        let d = xor_distance_32(black_box(&a), black_box(&b));
        sum_asm += common_prefix_len_32(black_box(&a), black_box(&b)) as u64 + d[23] as u64;
    }
    let dt_asm = t0.elapsed();
    let cyc1 = rdtsc_serialized();

    let t1 = Instant::now();
    let mut sum_sca = 0u64;
    for _ in 0..ops {
        let d = xor_distance_32_scalar(black_box(&a), black_box(&b));
        sum_sca += common_prefix_len_32_scalar(black_box(&a), black_box(&b)) as u64 + d[23] as u64;
    }
    let dt_sca = t1.elapsed();
    assert_eq!(sum_asm, sum_sca);
    println!(
        "xor+cpl_32  (5M)   : ASM {:.2} Mops/s ({:.1} cyc/op) vs Scalar {:.2} Mops/s ({:.2}x)",
        ops as f64 / dt_asm.as_secs_f64() / 1e6,
        cyc1.saturating_sub(cyc0) as f64 / ops as f64,
        ops as f64 / dt_sca.as_secs_f64() / 1e6,
        dt_sca.as_secs_f64() / dt_asm.as_secs_f64(),
    );

    // 4. ct_eq_32 + secure_zero sanity under -O3 release
    assert!(ct_eq_32(black_box(&a), black_box(&a)));
    assert!(!ct_eq_32(black_box(&a), black_box(&b)));
    let mut secret = [0xFFu8; 64];
    secure_zero(black_box(&mut secret));
    assert!(black_box(secret).iter().all(|&x| x == 0));

    // 5. Lock-free SPSC packet ring (1M x 128B packets single-pair roundtrip)
    let (mut tx, mut rx) = SpscPacketRing::bounded(1024, 256).unwrap();
    let pkt = [0x5Au8; 128];
    let mut out = Vec::with_capacity(256);
    let ring_ops = 1_000_000usize;
    let t0 = Instant::now();
    for _ in 0..ring_ops {
        tx.try_push(black_box(&pkt)).unwrap();
        let n = rx.try_pop_into(&mut out).unwrap();
        black_box(n);
    }
    let dt_ring = t0.elapsed();
    println!(
        "SpscPacketRing 128B: {:.2} Mpkt/s ({:.2} GB/s)",
        ring_ops as f64 / dt_ring.as_secs_f64() / 1e6,
        (ring_ops * pkt.len()) as f64 / dt_ring.as_secs_f64() / 1e9,
    );
}
