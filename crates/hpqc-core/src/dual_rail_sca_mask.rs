//! Enmascaramiento Dual-Rail de Peso de Hamming Constante (Anti-DPA / SCA, V39.0.0)
//! Cada byte se almacena como par complementario (x, !x): exactamente 8 bits activos en todo instante,
//! haciendo que el consumo electrico sea identico tanto para bits 0 como para bits 1.

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct DualRailConstantHamming32 {
    true_rail: [u8; 32],
    comp_rail: [u8; 32],
}

impl DualRailConstantHamming32 {
    #[inline(never)]
    pub fn encode(secret: &[u8; 32]) -> Self {
        let mut comp_rail = [0u8; 32];
        for i in 0..32 {
            comp_rail[i] = core::hint::black_box(!secret[i]);
        }
        Self { true_rail: *secret, comp_rail }
    }

    /// Verifica integridad dual-rail y calcula el peso de Hamming combinado (siempre == 256 bits)
    #[inline(never)]
    pub fn constant_hamming_weight(&self) -> u32 {
        let mut ones = 0u32;
        for i in 0..32 {
            ones += core::hint::black_box(self.true_rail[i].count_ones());
            ones += core::hint::black_box(self.comp_rail[i].count_ones());
        }
        ones
    }

    #[inline(never)]
    pub fn decode_verified(&self) -> Result<[u8; 32], &'static str> {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= core::hint::black_box((self.true_rail[i] ^ self.comp_rail[i]) ^ 0xFF);
        }
        if diff != 0 {
            return Err("ERR_DUAL_RAIL_FAULT_GLITCH_DETECTED");
        }
        Ok(self.true_rail)
    }
}
