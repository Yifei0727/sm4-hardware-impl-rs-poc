//! ARM SM4 硬件加速实现
//! 使用 ARM Cryptography Extensions 中的 SM4 指令

#![cfg(target_arch = "aarch64")]

use std::arch::aarch64::*;
use crate::cipher::{Sm4Cipher, SM4_BLOCK_SIZE, SM4_KEY_SIZE};

/// SM4 轮数
pub const SM4_ROUNDS: usize = 32;

/// SM4 加密上下文
pub struct Sm4Arm {
    /// 轮密钥 (32个)
    round_keys: [u32; SM4_ROUNDS],
}

impl Sm4Arm {
    /// 创建新的 SM4 上下文并进行密钥扩展
    ///
    /// # 参数
    /// * `key` - 128位密钥 (16字节)
    ///
    /// # 安全性
    /// 此函数使用 ARM SM4 硬件指令,必须在支持 SM4 的 CPU 上运行
    pub fn new(key: &[u8; SM4_KEY_SIZE]) -> Self {
        let mut ctx = Sm4Arm {
            round_keys: [0u32; SM4_ROUNDS],
        };

        unsafe {
            ctx.key_expansion(key);
        }

        ctx
    }

    /// 使用硬件指令进行密钥扩展
    #[target_feature(enable = "sm4,neon")]
    unsafe fn key_expansion(&mut self, key: &[u8; SM4_KEY_SIZE]) {
        // SM4 密钥扩展的系统参数 FK
        const FK: [u32; 4] = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];

        // SM4 密钥扩展的固定参数 CK (每4轮打包成一个 uint32x4_t)
        const CK: [[u32; 4]; 8] = [
            [0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269],
            [0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9],
            [0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249],
            [0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9],
            [0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229],
            [0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299],
            [0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209],
            [0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279],
        ];

        // 将密钥转换为 u32 数组 (大端序)
        let mut mk = [0u32; 4];
        for i in 0..4 {
            mk[i] =
                u32::from_be_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
        }

        // K[0..3] = MK[0..3] ^ FK[0..3]
        let mut k = [0u32; 4];
        for i in 0..4 {
            k[i] = mk[i] ^ FK[i];
        }

        // 生成 32 个轮密钥，每次处理4个
        for i in 0..8 {
            // 加载当前密钥状态
            let state = vld1q_u32(k.as_ptr());
            // 加载 CK 常量
            let ck = vld1q_u32(CK[i].as_ptr());
            // 使用 SM4EKEY 指令生成 4 个轮密钥
            let result = vsm4ekeyq_u32(state, ck);

            // 存储这4个轮密钥
            vst1q_u32(self.round_keys[i * 4..].as_mut_ptr(), result);

            // 更新密钥状态用于下一轮
            // SM4EKEY 的输出就是下一轮的输入状态
            vst1q_u32(k.as_mut_ptr(), result);
        }
    }

    /// 使用硬件加速进行 SM4 加密
    ///
    /// # 参数
    /// * `input` - 输入明文块 (16字节)
    /// * `output` - 输出密文块 (16字节)
    #[target_feature(enable = "sm4,neon")]
    pub unsafe fn encrypt_block_native(
        &self,
        input: &[u8; SM4_BLOCK_SIZE],
        output: &mut [u8; SM4_BLOCK_SIZE],
    ) {
        // 将输入转换为 u32 数组 (大端序)
        let mut state = [0u32; 4];
        for i in 0..4 {
            state[i] = u32::from_be_bytes([
                input[i * 4],
                input[i * 4 + 1],
                input[i * 4 + 2],
                input[i * 4 + 3],
            ]);
        }

        // 执行 32 轮加密，每次处理4轮
        // vsm4e_u32 执行 4 轮 SM4 加密
        for round in 0..8 {
            let state_vec = vld1q_u32(state.as_ptr());
            let rk = vld1q_u32(self.round_keys[round * 4..].as_ptr());
            let result = vsm4eq_u32(state_vec, rk);
            vst1q_u32(state.as_mut_ptr(), result);
        }

        // 反序输出 (大端序) - SM4 要求输出时反转字节序
        for i in 0..4 {
            let bytes = state[3 - i].to_be_bytes();
            output[i * 4] = bytes[0];
            output[i * 4 + 1] = bytes[1];
            output[i * 4 + 2] = bytes[2];
            output[i * 4 + 3] = bytes[3];
        }
    }

    /// 使用硬件加速进行 SM4 解密
    ///
    /// # 参数
    /// * `input` - 输入密文块 (16字节)
    /// * `output` - 输出明文块 (16字节)
    #[target_feature(enable = "sm4,neon")]
    pub unsafe fn decrypt_block_native(
        &self,
        input: &[u8; SM4_BLOCK_SIZE],
        output: &mut [u8; SM4_BLOCK_SIZE],
    ) {
        // 将输入转换为 u32 数组 (大端序)
        let mut state = [0u32; 4];
        for i in 0..4 {
            state[i] = u32::from_be_bytes([
                input[i * 4],
                input[i * 4 + 1],
                input[i * 4 + 2],
                input[i * 4 + 3],
            ]);
        }

        // 执行 32 轮解密 (使用反向轮密钥)，每次处理4轮
        // SM4 解密就是使用反向的轮密钥进行加密
        for round in (0..8).rev() {
            let state_vec = vld1q_u32(state.as_ptr());
            // 反向加载轮密钥 (4个密钥需要反序)
            let rev_rk = [
                self.round_keys[round * 4 + 3],
                self.round_keys[round * 4 + 2],
                self.round_keys[round * 4 + 1],
                self.round_keys[round * 4],
            ];
            let rk = vld1q_u32(rev_rk.as_ptr());
            let result = vsm4eq_u32(state_vec, rk);
            vst1q_u32(state.as_mut_ptr(), result);
        }

        // 反序输出 (大端序)
        for i in 0..4 {
            let bytes = state[3 - i].to_be_bytes();
            output[i * 4] = bytes[0];
            output[i * 4 + 1] = bytes[1];
            output[i * 4 + 2] = bytes[2];
            output[i * 4 + 3] = bytes[3];
        }
    }
}

impl Sm4Cipher for Sm4Arm {
    fn encrypt_block(&self, input: &[u8; SM4_BLOCK_SIZE], output: &mut [u8; SM4_BLOCK_SIZE]) {
        unsafe { self.encrypt_block_native(input, output) }
    }

    fn decrypt_block(&self, input: &[u8; SM4_BLOCK_SIZE], output: &mut [u8; SM4_BLOCK_SIZE]) {
        unsafe { self.decrypt_block_native(input, output) }
    }
}

/// 检测 CPU 是否支持 SM4 硬件加速
pub fn is_sm4_supported() -> bool {
    std::arch::is_aarch64_feature_detected!("sm4")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sm4_encrypt_decrypt() {
        if !is_sm4_supported() {
            println!("跳过测试: CPU 不支持 SM4");
            return;
        }

        let key = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];

        let plaintext = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];

        let ctx = Sm4Arm::new(&key);
        let mut ciphertext = [0u8; SM4_BLOCK_SIZE];
        let mut decrypted = [0u8; SM4_BLOCK_SIZE];

        unsafe {
            ctx.encrypt_block_native(&plaintext, &mut ciphertext);
            ctx.decrypt_block_native(&ciphertext, &mut decrypted);
        }

        assert_eq!(plaintext, decrypted);
    }
}
