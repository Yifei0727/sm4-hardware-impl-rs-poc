pub const SM4_BLOCK_SIZE: usize = 16;
pub const SM4_KEY_SIZE: usize = 16;

pub trait Sm4Cipher {
    fn encrypt_block(&self, input: &[u8; SM4_BLOCK_SIZE], output: &mut [u8; SM4_BLOCK_SIZE]);
    fn decrypt_block(&self, input: &[u8; SM4_BLOCK_SIZE], output: &mut [u8; SM4_BLOCK_SIZE]);
}
