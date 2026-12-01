use sha2::{Digest, Sha384};
use zeroize::Zeroize;

pub const MAX_REPETITION_COUNT: usize = 5;
pub const MAX_BYTE_FREQUENCY_IN_64B: usize = 12;

/// Pruebas continuas de salud NIST SP 800-90B (RCT + APT) sobre fuente TRNG de hardware (#![no_std])
pub fn validate_trng_health_sp800_90b(raw_hw_samples: &[u8; 64]) -> Result<(), &'static str> {
    // 1. Repetition Count Test (RCT): detecta generador atascado (ej. all-zeros / all-ones)
    let mut consecutive = 1usize;
    for i in 1..raw_hw_samples.len() {
        if raw_hw_samples[i] == raw_hw_samples[i - 1] {
            consecutive += 1;
            if consecutive >= MAX_REPETITION_COUNT {
                return Err("ERR_NIST_SP800_90B_RCT_TRNG_STUCK");
            }
        } else {
            consecutive = 1;
        }
    }
    // 2. Adaptive Proportion Test (APT): detecta sesgo fisico en ventana de 64 bytes
    let mut counts = [0usize; 256];
    for &b in raw_hw_samples.iter() {
        counts[b as usize] += 1;
        if counts[b as usize] > MAX_BYTE_FREQUENCY_IN_64B {
            return Err("ERR_NIST_SP800_90B_APT_TRNG_BIASED");
        }
    }
    Ok(())
}

/// Acondicionador criptografico dual SHA-384(HW_TRNG || AUX_ENTROPY) con borrado de buffers
pub fn condition_dual_entropy(hw_trng: &mut [u8; 64], aux_entropy: &mut [u8; 64]) -> Result<[u8; 32], &'static str> {
    validate_trng_health_sp800_90b(hw_trng)?;
    let mut hasher = Sha384::new();
    hasher.update(b"HPQC-SP800-90B-CONDITIONER-V7");
    hasher.update(&*hw_trng);
    hasher.update(&*aux_entropy);
    let digest = hasher.finalize();
    hw_trng.zeroize();
    aux_entropy.zeroize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest[..32]);
    Ok(seed)
}
