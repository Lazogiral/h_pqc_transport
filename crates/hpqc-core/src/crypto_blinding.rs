//! Cegado Criptografico Booleano (Cryptographic Blinding - V31.0.0)
//! 100% libre de codigo inseguro (#![deny(unsafe_code)]) con borrado automatico ZeroizeOnDrop.

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct BlindedSecret32 {
    share_masked: [u8; 32],
    random_blind: [u8; 32],
}

impl BlindedSecret32 {
    #[inline(never)]
    pub fn blind(secret_key: &[u8; 32], fresh_random_mask: &[u8; 32]) -> Self {
        let mut share_masked = [0u8; 32];
        for i in 0..32 {
            share_masked[i] = core::hint::black_box(secret_key[i] ^ fresh_random_mask[i]);
        }
        Self { share_masked, random_blind: *fresh_random_mask }
    }

    #[inline(never)]
    pub fn refresh_blinding(&mut self, next_random_mask: &[u8; 32]) {
        for i in 0..32 {
            let delta = core::hint::black_box(self.random_blind[i] ^ next_random_mask[i]);
            self.share_masked[i] = core::hint::black_box(self.share_masked[i] ^ delta);
            self.random_blind[i] = next_random_mask[i];
        }
    }

    #[inline(never)]
    pub fn unblind(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = core::hint::black_box(self.share_masked[i] ^ self.random_blind[i]);
        }
        out
    }
}
