use std::time::{Duration, Instant};
use clap::{Parser, ValueEnum};

use arm_sm4_hardware::cipher::{Sm4Cipher, SM4_BLOCK_SIZE, SM4_KEY_SIZE};
use arm_sm4_hardware::sm4_cpu::Sm4Cpu;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use arm_sm4_hardware::sm4_x86::{is_sm4_supported as avx512_supported, sm4_encrypt_avx512};
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
use arm_sm4_hardware::sm4_arm::is_sm4_supported as arm_sm4_supported;

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Backend {
    Auto,
    Cpu,
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Avx512,
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    Arm,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Runtime {
    Thread,
    Rayon,
}

#[derive(Parser, Debug)]
#[command(name = "bench-sm4", about = "Multithreaded SM4 throughput benchmark")]
struct Args {
    /// Total size to encrypt in bytes (default 256 MB)
    #[arg(long, default_value_t = 256 * 1024 * 1024)]
    size: usize,
    /// Number of threads for CPU backend
    #[arg(long, default_value_t = 0)]
    threads: usize,
    /// Backend to use
    #[arg(long, value_enum, default_value_t = Backend::Auto)]
    backend: Backend,
    /// Runtime: thread or rayon
    #[arg(long, value_enum, default_value_t = Runtime::Rayon)]
    runtime: Runtime,
    /// Warmup time in ms
    #[arg(long, default_value_t = 200)]
    warmup_ms: u64,
}

fn main() {
    let args = Args::parse();
    let size = align_size(args.size, SM4_BLOCK_SIZE);
    let mut pt = vec![0u8; size];
    let mut ct = vec![0u8; size];
    let key = [0u8; SM4_KEY_SIZE];

    // Warmup
    if args.warmup_ms > 0 {
        let warm_end = Instant::now() + Duration::from_millis(args.warmup_ms);
        while Instant::now() < warm_end {
            cpu_encrypt_single_thread(&key, &pt[..SM4_BLOCK_SIZE * 4], &mut ct[..SM4_BLOCK_SIZE * 4]);
        }
    }

    // Select backend
    #[allow(unused_mut)]
    let mut backend = args.backend;
    match args.backend {
        Backend::Auto => {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if avx512_supported() {
                    backend = Backend::Avx512;
                } else {
                    backend = Backend::Cpu;
                }
            }
            #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
            {
                if arm_sm4_supported() {
                    backend = Backend::Arm;
                } else {
                    backend = Backend::Cpu;
                }
            }
            #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", target_arch = "arm")))]
            {
                backend = Backend::Cpu;
            }
        }
        _ => {}
    }

    let start = Instant::now();
    match backend {
        Backend::Cpu => match args.runtime {
            Runtime::Rayon => cpu_encrypt_rayon(&key, &pt, &mut ct, args.threads),
            Runtime::Thread => cpu_encrypt_threads(&key, &pt, &mut ct, args.threads),
        },
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        Backend::Avx512 => {
            sm4_encrypt_avx512(key, &pt, &mut ct).expect("AVX-512 bulk encrypt failed");
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        Backend::Arm => {
            match args.runtime {
                Runtime::Rayon => cpu_encrypt_rayon(&key, &pt, &mut ct, args.threads),
                Runtime::Thread => cpu_encrypt_threads(&key, &pt, &mut ct, args.threads),
            }
        }
        Backend::Auto => {
            // Should not reach: Auto resolved above; fallback to CPU
            match args.runtime {
                Runtime::Rayon => cpu_encrypt_rayon(&key, &pt, &mut ct, args.threads),
                Runtime::Thread => cpu_encrypt_threads(&key, &pt, &mut ct, args.threads),
            }
        }
    }
    let elapsed = start.elapsed();
    let mb = size as f64 / (1024.0 * 1024.0);
    let secs = elapsed.as_secs_f64();
    let throughput = mb / secs;
    println!(
        "Backend={:?} Runtime={:?} Size={:.2} MB Time={:.3} s Throughput={:.2} MB/s",
        backend, args.runtime, mb, secs, throughput
    );
}

fn align_size(size: usize, block: usize) -> usize {
    if size % block == 0 { size } else { size + (block - (size % block)) }
}

fn cpu_encrypt_single_thread(key: &[u8; SM4_KEY_SIZE], pt: &[u8], ct: &mut [u8]) {
    let cipher = Sm4Cpu::new(key);
    for (src, dst) in pt.chunks_exact(SM4_BLOCK_SIZE).zip(ct.chunks_exact_mut(SM4_BLOCK_SIZE)) {
        let mut block = [0u8; SM4_BLOCK_SIZE];
        block.copy_from_slice(src);
        let mut out = [0u8; SM4_BLOCK_SIZE];
        cipher.encrypt_block(&block, &mut out);
        dst.copy_from_slice(&out);
    }
}

fn cpu_encrypt_threads(key: &[u8; SM4_KEY_SIZE], pt: &[u8], ct: &mut [u8], threads: usize) {
    let n_threads = if threads == 0 { num_cpus::get() } else { threads };
    let chunk = pt.len() / n_threads;
    let mut handles = Vec::with_capacity(n_threads);
    for t in 0..n_threads {
        let start = t * chunk;
        let end = if t == n_threads - 1 { pt.len() } else { (t + 1) * chunk };
        let slice_in = pt[start..end].to_vec();
        let mut slice_out = vec![0u8; end - start];
        let key_copy = *key;
        handles.push(std::thread::spawn(move || {
            cpu_encrypt_single_thread(&key_copy, &slice_in, &mut slice_out);
            (start, slice_out)
        }));
    }
    for h in handles {
        let (start, slice_out) = h.join().expect("thread failed");
        ct[start..start + slice_out.len()].copy_from_slice(&slice_out);
    }
}

fn cpu_encrypt_rayon(key: &[u8; SM4_KEY_SIZE], pt: &[u8], ct: &mut [u8], threads: usize) {
    use rayon::prelude::*;
    if threads > 0 {
        rayon::ThreadPoolBuilder::new().num_threads(threads).build_global().ok();
    }
    ct.par_chunks_mut(SM4_BLOCK_SIZE)
        .zip(pt.par_chunks(SM4_BLOCK_SIZE))
        .for_each(|(dst, src)| {
            let cipher = Sm4Cpu::new(key);
            let mut block = [0u8; SM4_BLOCK_SIZE];
            block.copy_from_slice(src);
            let mut out = [0u8; SM4_BLOCK_SIZE];
            cipher.encrypt_block(&block, &mut out);
            dst.copy_from_slice(&out);
        });
}
