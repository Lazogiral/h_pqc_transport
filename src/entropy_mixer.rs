//! Mezclador Soberano de Entropia Multi-Fuente Anti-Troyano de Silicio (V27.0.0 - Punto Ciego 2)
//! Combina CSPRNG del SO + Jitter fisico de reloj de CPU + Semilla externa mediante HKDF-SHA384.
//! Incluso si RDRAND o el TPM tuvieran puerta trasera de fabrica, la salida es impredecible.

use ring::{
    digest::{digest, SHA384},
    hkdf::{Salt, HKDF_SHA384},
    rand::{SecureRandom, SystemRandom},
};
use std::time::Instant;
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

pub struct SovereignEntropyMixer;

impl SovereignEntropyMixer {
    /// Recolecta 64 muestras fisicas de fluctuacion de latencia (jitter) en nanosegundos
    pub fn harvest_cpu_clock_jitter() -> Zeroizing<[u8; 48]> {
        let mut raw = Zeroizing::new(Vec::with_capacity(64 * 8));
        let mut acc: u64 = 0x9E37_79B9_7F4A_7C15;
        for round in 0..64u64 {
            let t0 = Instant::now();
            for step in 0..16u64 {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(round ^ step);
                core::hint::black_box(acc);
            }
            let delta = t0.elapsed().as_nanos() as u64 ^ acc;
            raw.extend_from_slice(&delta.to_le_bytes());
        }
        let d = digest(&SHA384, &raw);
        let mut out = Zeroizing::new([0u8; 48]);
        out.copy_from_slice(d.as_ref());
        out
    }

    /// Mezcla 3 fuentes independientes: SO + Jitter CPU + Entropia externa del operador/sensor
    pub fn generate_sovereign_seed(external_entropy: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let mut os_rand = Zeroizing::new([0u8; 48]);
        SystemRandom::new().fill(&mut *os_rand).map_err(|_| "ERR_OS_CSPRNG")?;
        let jitter = Self::harvest_cpu_clock_jitter();

        let mut pool = Zeroizing::new(Vec::with_capacity(96 + external_entropy.len()));
        pool.extend_from_slice(&*os_rand);
        pool.extend_from_slice(&*jitter);
        pool.extend_from_slice(external_entropy);

        let salt = Salt::new(HKDF_SHA384, &*jitter);
        let prk = salt.extract(&pool);
        let okm = prk.expand(&[b"HPQC-NEXUS-SOVEREIGN-ENTROPY-V27"], KeyLen32).map_err(|_| "ERR_HKDF")?;
        let mut out = Zeroizing::new([0u8; 32]);
        okm.fill(&mut *out).map_err(|_| "ERR_HKDF_FILL")?;
        Ok(out)
    }
}
