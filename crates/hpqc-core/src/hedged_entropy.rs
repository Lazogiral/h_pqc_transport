//! PRNG Hedged Multi-Fuente (V14.0.0)
//! Mezcla TRNG Hardware + Jitter de Reloj CPU + Secreto Único de Fábrica mediante HKDF-SHA384.
//! Garantiza impredecibilidad incluso si el TRNG hardware queda atascado en ceros en combate.

use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::Zeroize;

pub struct HedgedSiliconEntropyPool {
    factory_root_secret: [u8; 32],
    state_counter: u64,
}

impl Drop for HedgedSiliconEntropyPool {
    fn drop(&mut self) {
        self.factory_root_secret.zeroize();
        self.state_counter = 0;
    }
}

impl HedgedSiliconEntropyPool {
    pub fn new(factory_root_secret: [u8; 32]) -> Self {
        Self {
            factory_root_secret,
            state_counter: 1,
        }
    }

    /// Extrae 32 bytes impredecibles mezclando hardware_trng, cpu_jitter y secreto de fábrica
    pub fn derive_hedged_seed(
        &mut self,
        hardware_trng_sample: &[u8; 32],
        cpu_cycle_jitter: u64,
    ) -> Result<[u8; 32], &'static str> {
        let mut ikm = [0u8; 80];
        ikm[0..32].copy_from_slice(&self.factory_root_secret);
        ikm[32..64].copy_from_slice(hardware_trng_sample);
        ikm[64..72].copy_from_slice(&cpu_cycle_jitter.to_be_bytes());
        ikm[72..80].copy_from_slice(&self.state_counter.to_be_bytes());

        self.state_counter = self.state_counter.checked_add(1).ok_or("ERR_ENTROPY_COUNTER_OVERFLOW")?;

        let hk = Hkdf::<Sha384>::new(Some(b"HPQC-HEDGED-ENTROPY-V14"), &ikm);
        let mut out = [0u8; 32];
        hk.expand(b"SILICON-CSP-SEED", &mut out).map_err(|_| "ERR_HKDF_EXPAND")?;
        ikm.zeroize();
        Ok(out)
    }
}
