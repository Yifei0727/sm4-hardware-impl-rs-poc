use arm_sm4_hardware::{Sm4, Sm4Cipher, SM4_KEY_SIZE, SM4_BLOCK_SIZE};
#[cfg(target_arch = "aarch64")]
use arm_sm4_hardware::sm4_arm;
fn main() {
    println!("=== SM4 Unified Interface Demo ===");
    let key: [u8; SM4_KEY_SIZE] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    ];
    println!("Key: {}", hex::encode(&key));
    let plaintext: [u8; SM4_BLOCK_SIZE] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    ];
    println!("Plaintext: {}", hex::encode(&plaintext));
    // Auto-selected backend
    println!("\n--- Auto Selection Mode ---");
    #[cfg(target_arch = "aarch64")]
    {
        if sm4_arm::is_sm4_supported() {
            println!("Environment: ARM64 with SM4 Hardware Support");
        } else {
            println!("Environment: ARM64 without SM4 Hardware Support (CPU Fallback)");
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        println!("Environment: Non-ARM64 (CPU Implementation)");
    }
    let cipher = Sm4::new(&key);
    run_demo(&cipher, &plaintext);
    run_perf(&cipher, "Auto-Selected Backend");
    // Explicit CPU Mode (for comparison/testing as requested)
    println!("\n--- Explicit CPU Mode ---");
    use arm_sm4_hardware::sm4_cpu::Sm4Cpu;
    let cpu_cipher = Sm4Cpu::new(&key);
    run_demo(&cpu_cipher, &plaintext);
    run_perf(&cpu_cipher, "CPU Backend");
}
fn run_demo(cipher: &impl Sm4Cipher, plaintext: &[u8; SM4_BLOCK_SIZE]) {
    let mut ciphertext = [0u8; SM4_BLOCK_SIZE];
    cipher.encrypt_block(plaintext, &mut ciphertext);
    println!("Encrypted: {}", hex::encode(&ciphertext));
    let mut decrypted = [0u8; SM4_BLOCK_SIZE];
    cipher.decrypt_block(&ciphertext, &mut decrypted);
    println!("Decrypted: {}", hex::encode(&decrypted));
    if plaintext == &decrypted {
        println!("Verification: SUCCESS");
    } else {
        println!("Verification: FAILED");
    }
}
fn run_perf(cipher: &impl Sm4Cipher, name: &str) {
    use std::time::Instant;
    let buf = [0u8; SM4_BLOCK_SIZE];
    let mut out = [0u8; SM4_BLOCK_SIZE];
    // Warmup
    for _ in 0..1000 {
        cipher.encrypt_block(&buf, &mut out);
    }
    let iterations = 1_000_000;
    let start = Instant::now();
    for _ in 0..iterations {
        cipher.encrypt_block(&buf, &mut out);
    }
    let duration = start.elapsed();
    let ops = iterations as f64 / duration.as_secs_f64();
    let mbps = (ops * SM4_BLOCK_SIZE as f64) / (1024.0 * 1024.0);
    println!("Performance ({}) : {:.2} MB/s ({:.2} ops/s)", name, mbps, ops);
}
