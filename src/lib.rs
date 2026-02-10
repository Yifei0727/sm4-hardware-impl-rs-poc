#![cfg_attr(target_arch = "aarch64", feature(stdarch_aarch64_feature_detection, stdarch_neon_sm4))]

pub mod cipher;
pub mod sm4_cpu;

#[cfg(target_arch = "aarch64")]
pub mod sm4_arm;
pub mod sm4_x86;

pub use cipher::{Sm4Cipher, SM4_KEY_SIZE, SM4_BLOCK_SIZE};

pub enum Sm4Backend {
    Cpu(sm4_cpu::Sm4Cpu),
    #[cfg(target_arch = "aarch64")]
    Arm(sm4_arm::Sm4Arm),
}

pub struct Sm4 {
    backend: Sm4Backend,
}

impl Sm4 {
     pub fn new(key: &[u8; SM4_KEY_SIZE]) -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            if sm4_arm::is_sm4_supported() {
                 return Sm4 {
                    backend: Sm4Backend::Arm(sm4_arm::Sm4Arm::new(key))
                 };
            }
        }

        // Default or fallback
        Sm4 {
            backend: Sm4Backend::Cpu(sm4_cpu::Sm4Cpu::new(key))
        }
    }
}

impl Sm4Cipher for Sm4 {
     fn encrypt_block(&self, input: &[u8; SM4_BLOCK_SIZE], output: &mut [u8; SM4_BLOCK_SIZE]) {
        match &self.backend {
            Sm4Backend::Cpu(ctx) => ctx.encrypt_block(input, output),
            #[cfg(target_arch = "aarch64")]
            Sm4Backend::Arm(ctx) => {
                ctx.encrypt_block(input, output)
            },
        }
    }

    fn decrypt_block(&self, input: &[u8; SM4_BLOCK_SIZE], output: &mut [u8; SM4_BLOCK_SIZE]) {
        match &self.backend {
            Sm4Backend::Cpu(ctx) => ctx.decrypt_block(input, output),
             #[cfg(target_arch = "aarch64")]
            Sm4Backend::Arm(ctx) => {
                 ctx.decrypt_block(input, output)
            },
        }
    }
}
