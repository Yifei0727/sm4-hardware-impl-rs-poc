//! x86/x86_64 SM4 硬件加速实现
//!
//! Optimization Strategy:
//! 1. Use GFNI (`vgf2p8affineinvqb`) for hardware-accelerated S-Box calculation.
//! 2. Use AVX-512 to process 16 blocks (256 bytes) in parallel using Transpose layout.

#![cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#![allow(non_snake_case)]

use crate::cipher::{Sm4Cipher, SM4_BLOCK_SIZE, SM4_KEY_SIZE};
use crate::sm4_cpu::Sm4Cpu;

#[cfg(target_arch = "x86")]
use std::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

const SM4_ROUNDS: usize = 32;

// 固定参数 FK 与 CK
const FK: [u32; 4] = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC];
const CK: [u32; 32] = [
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269, 0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249, 0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229, 0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209, 0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
];

// SM4 S 盒表（仅用于密钥扩展或回退路径）
static SM4_SBOX_TABLE: [u8; 256] = [
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
];

pub struct Sm4X86 {
    inner: Sm4Cpu,
    rk: [u32; SM4_ROUNDS],
}

impl Sm4X86 {
    pub fn new(key: &[u8; SM4_KEY_SIZE]) -> Self {
        let rk = sm4_key_schedule(*key);
        Sm4X86 {
            inner: Sm4Cpu::new(key),
            rk,
        }
    }
}

impl Sm4Cipher for Sm4X86 {
    fn encrypt_block(&self, input: &[u8; SM4_BLOCK_SIZE], output: &mut [u8; SM4_BLOCK_SIZE]) {
        // 单块加密直接调用 CPU 实现（通常单块 SIMD 开销大）
        self.inner.encrypt_block(input, output);
    }

    fn decrypt_block(&self, input: &[u8; SM4_BLOCK_SIZE], output: &mut [u8; SM4_BLOCK_SIZE]) {
        self.inner.decrypt_block(input, output);
    }
}

/// 检测 CPU 是否支持 SM4 硬件加速 (AVX512F + AVX512BW + GFNI)
pub fn is_sm4_supported() -> bool {
    is_avx512_gfni_available()
}

#[inline]
fn is_avx512_gfni_available() -> bool {
    is_x86_feature_detected!("avx512f")
        && is_x86_feature_detected!("avx512bw")
        && is_x86_feature_detected!("gfni")
}

// -----------------------------------------------------------------------------------------
// 高性能并行实现 (AVX-512 + GFNI) - 16 blocks (256 bytes)
// -----------------------------------------------------------------------------------------

#[target_feature(enable = "avx512f,avx512bw,gfni")]
unsafe fn sm4_sbox_gfni(x: __m512i) -> __m512i {
    // 预计算的 SM4 S-Box 仿射参数
    let ma1 = _mm512_set1_epi64(0x573B724391672B16u64 as i64);
    let cb1 = _mm512_set1_epi64(0xCA56285093B3E59Du64 as i64);

    let ma2 = _mm512_set1_epi64(0x61F7A4D7E2B08C39u64 as i64);
    let cb2 = _mm512_set1_epi64(0x192D4A3C056B7E8Fu64 as i64);

    // 1. Inner Affine + Inverse
    // _mm512_gf2p8affineinv_epi64_epi8(x, A, imm8) -> Inverse(Affine(x, A))
    let val = _mm512_gf2p8affineinv_epi64_epi8(x, ma1, 0);
    let val_xored = _mm512_xor_si512(val, cb1);

    // 2. Outer Affine
    // _mm512_gf2p8affine_epi64_epi8(x, A, imm8) -> Affine(x, A)
    let res = _mm512_gf2p8affine_epi64_epi8(val_xored, ma2, 0);
    let res_xored = _mm512_xor_si512(res, cb2);

    res_xored
}

#[target_feature(enable = "avx512f,avx512bw,gfni")]
unsafe fn sm4_round_gfni(x0: __m512i, x1: __m512i, x2: __m512i, x3: __m512i, rk: u32) -> __m512i {
    let rk_vec = _mm512_set1_epi32(rk as i32);

    // A = X1 ^ X2 ^ X3 ^ rk
    let a = _mm512_xor_si512(_mm512_xor_si512(x1, x2), _mm512_xor_si512(x3, rk_vec));

    // B = S-Box(A)
    let b = sm4_sbox_gfni(a);

    // L-Transform: L(B) = B ^ (B <<< 2) ^ (B <<< 10) ^ (B <<< 18) ^ (B <<< 24)
    let b_rol2 = _mm512_rol_epi32(b, 2);
    let b_rol10 = _mm512_rol_epi32(b, 10);
    let b_rol18 = _mm512_rol_epi32(b, 18);
    let b_rol24 = _mm512_rol_epi32(b, 24);

    let l_b = _mm512_xor_si512(
        _mm512_xor_si512(b, b_rol2),
        _mm512_xor_si512(_mm512_xor_si512(b_rol10, b_rol18), b_rol24),
    );

    // X_new = X0 ^ L(B)
    _mm512_xor_si512(x0, l_b)
}

#[target_feature(enable = "avx512f,avx512bw,gfni")]
unsafe fn encrypt_16_blocks_gfni(rk: &[u32; 32], input: *const u8, output: *mut u8) {
    // 1. Load Data (4 ZMMs = 16 blocks of 16 bytes)
    let mut v0 = _mm512_loadu_si512(input.add(0) as *const _);
    let mut v1 = _mm512_loadu_si512(input.add(64) as *const _);
    let mut v2 = _mm512_loadu_si512(input.add(128) as *const _);
    let mut v3 = _mm512_loadu_si512(input.add(192) as *const _);

    // Big Endian Fix (SM4 uses BE, x86 uses LE)
    let bswap_mask = _mm512_set_epi64(
        0x0c0d0e0f08090a0bu64 as i64,
        0x0405060700010203u64 as i64,
        0x0c0d0e0f08090a0bu64 as i64,
        0x0405060700010203u64 as i64,
        0x0c0d0e0f08090a0bu64 as i64,
        0x0405060700010203u64 as i64,
        0x0c0d0e0f08090a0bu64 as i64,
        0x0405060700010203u64 as i64,
    );

    v0 = _mm512_shuffle_epi8(v0, bswap_mask);
    v1 = _mm512_shuffle_epi8(v1, bswap_mask);
    v2 = _mm512_shuffle_epi8(v2, bswap_mask);
    v3 = _mm512_shuffle_epi8(v3, bswap_mask);

    // 2. Transpose 4x4 (across 16 blocks)
    // Goal: X0 contains 1st word of all 16 blocks, X1 contains 2nd word, etc.
    let t0 = _mm512_unpacklo_epi32(v0, v1);
    let t1 = _mm512_unpackhi_epi32(v0, v1);
    let t2 = _mm512_unpacklo_epi32(v2, v3);
    let t3 = _mm512_unpackhi_epi32(v2, v3);

    let mut x0 = _mm512_unpacklo_epi64(t0, t2);
    let mut x1 = _mm512_unpackhi_epi64(t0, t2);
    let mut x2 = _mm512_unpacklo_epi64(t1, t3);
    let mut x3 = _mm512_unpackhi_epi64(t1, t3);

    // 3. SM4 Rounds
    for i in 0..SM4_ROUNDS {
        let next = sm4_round_gfni(x0, x1, x2, x3, rk[i]);
        x0 = x1;
        x1 = x2;
        x2 = x3;
        x3 = next;
    }

    // 4. Reverse Transpose & Reverse Output Order (SM4 outputs Y3, Y2, Y1, Y0)
    let y0 = x3;
    let y1 = x2;
    let y2 = x1;
    let y3 = x0;

    let r0 = _mm512_unpacklo_epi64(y0, y1);
    let r1 = _mm512_unpackhi_epi64(y0, y1);
    let r2 = _mm512_unpacklo_epi64(y2, y3);
    let r3 = _mm512_unpackhi_epi64(y2, y3);

    v0 = _mm512_unpacklo_epi32(r0, r2);
    v1 = _mm512_unpackhi_epi32(r0, r2);
    v2 = _mm512_unpacklo_epi32(r1, r3);
    v3 = _mm512_unpackhi_epi32(r1, r3);

    // 5. BSWAP Back and Store
    v0 = _mm512_shuffle_epi8(v0, bswap_mask);
    v1 = _mm512_shuffle_epi8(v1, bswap_mask);
    v2 = _mm512_shuffle_epi8(v2, bswap_mask);
    v3 = _mm512_shuffle_epi8(v3, bswap_mask);

    _mm512_storeu_si512(output.add(0) as *mut _, v0);
    _mm512_storeu_si512(output.add(64) as *mut _, v1);
    _mm512_storeu_si512(output.add(128) as *mut _, v2);
    _mm512_storeu_si512(output.add(192) as *mut _, v3);
}

// -----------------------------------------------------------------------------------------
// 通用 / CPU 回退实现
// -----------------------------------------------------------------------------------------

// 密钥扩展
fn sm4_key_schedule(key128: [u8; 16]) -> [u32; SM4_ROUNDS] {
    let mut mk = [0u32; 4];
    for i in 0..4 {
        mk[i] = u32::from_be_bytes([
            key128[4 * i],
            key128[4 * i + 1],
            key128[4 * i + 2],
            key128[4 * i + 3],
        ]);
    }
    let mut k = [0u32; 36];
    for i in 0..4 {
        k[i] = mk[i] ^ FK[i];
    }
    for i in 0..32 {
        let t = key_T(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i]);
        k[i + 4] = k[i] ^ t;
    }
    let mut rk = [0u32; 32];
    rk.copy_from_slice(&k[4..36]);
    rk
}

// 密钥扩展的 T' (包含 L' 变换)
fn key_T(x: u32) -> u32 {
    let b = sbox_word(x);
    // L'：B ⊕ (B <<< 13) ⊕ (B <<< 23)
    let rot13 = b.rotate_left(13);
    let rot23 = b.rotate_left(23);
    b ^ rot13 ^ rot23
}

// 标量 S 盒查表
#[inline]
fn sbox_word(w: u32) -> u32 {
    let b0 = SM4_SBOX_TABLE[(w & 0xFF) as usize] as u32;
    let b1 = SM4_SBOX_TABLE[((w >> 8) & 0xFF) as usize] as u32;
    let b2 = SM4_SBOX_TABLE[((w >> 16) & 0xFF) as usize] as u32;
    let b3 = SM4_SBOX_TABLE[((w >> 24) & 0xFF) as usize] as u32;
    (b0) | (b1 << 8) | (b2 << 16) | (b3 << 24)
}

// -----------------------------------------------------------------------------------------
// 对外 API
// -----------------------------------------------------------------------------------------

/// 使用 AVX-512 + GFNI 并行加密
///
/// 要求 CPU 支持 `avx512f`, `avx512bw`, `gfni`。
/// 如果数据长度足够（>= 256 字节），将并行处理 16 个块。
/// 剩余部分使用标量回退（或者内部的 1/4 块实现）。
pub fn sm4_encrypt_avx512(
    key: [u8; 16],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> Result<(), &'static str> {
    if plaintext.len() != ciphertext.len() || plaintext.len() % 16 != 0 {
        return Err("length mismatch or not multiple of 16");
    }
    if !is_avx512_gfni_available() {
        return Err("AVX-512/GFNI not available");
    }

    let rk = sm4_key_schedule(key);
    let mut i = 0;
    let len = plaintext.len();

    unsafe {
        // 1. 尝试 16 块并行 (256 bytes)
        while i + 256 <= len {
            encrypt_16_blocks_gfni(&rk, plaintext[i..].as_ptr(), ciphertext[i..].as_mut_ptr());
            i += 256;
        }
    }

    // 2. 剩余部分使用 CPU 通用实现 (或调用 Sm4Cpu)
    // 这里简单实现一个标量循环处理剩余块
    let fallback = Sm4Cpu::new(&key);
    while i < len {
        let mut in_blk = [0u8; 16];
        let mut out_blk = [0u8; 16];
        in_blk.copy_from_slice(&plaintext[i..i + 16]);
        fallback.encrypt_block(&in_blk, &mut out_blk);
        ciphertext[i..i + 16].copy_from_slice(&out_blk);
        i += 16;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avx512_gfni_rt_check() {
        if is_avx512_gfni_available() {
            let key = [0x12; 16];
            // 测试 20 个块：16 (SIMD) + 4 (Scalar Fallback)
            let pt = [0x55u8; 16 * 20];
            let mut ct = [0u8; 16 * 20];

            let res = sm4_encrypt_avx512(key, &pt, &mut ct);
            assert!(res.is_ok());

            // 验证标量结果一致性
            let cpu = Sm4Cpu::new(&key);
            let mut expected = [0u8; 16];
            cpu.encrypt_block(&pt[0..16].try_into().unwrap(), &mut expected);

            assert_eq!(&ct[0..16], &expected, "First block mismatch");

            // 验证第 17 块（回退路径）
            cpu.encrypt_block(&pt[256..272].try_into().unwrap(), &mut expected);
            assert_eq!(&ct[256..272], &expected, "Fallback block mismatch");
        } else {
            println!("Skipping AVX512+GFNI tests (features not detected)");
        }
    }
}
