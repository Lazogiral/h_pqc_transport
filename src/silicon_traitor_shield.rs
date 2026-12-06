//! Filosofia "Confianza Cero en el Silicio" / Anti-Traidor (V40.0.0)
//! Flujo: Entrada -> Disfrazar (SW) -> Procesar 2-de-3 Chips Distintos (HW)
//!     -> Soplon de Latencia (ns) + Verificar Testigo Matematico -> Des-disfrazar (SW) -> Salida.

use crate::ram_sentinel::ColdBootRamSentinel;
use ring::{hmac, rand::{SecureRandom, SystemRandom}};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChipBrand {
    ThalesHsmFab,
    NitrokeyOpenFab,
    RiscVSovereignFab,
}

/// Multiplicacion en campo finito de Galois GF(256) (polinomio AES 0x11B) para Shamir 2-de-3
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 { p ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1b; }
        b >>= 1;
    }
    p
}

fn gf256_inv(a: u8) -> u8 {
    // Exponenciacion a^254 en GF(256)
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 { res = gf256_mul(res, base); }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    res
}

pub struct IsolatedHardwareChip {
    pub brand: ChipBrand,
    pub x_coord: u8, // 1, 2 o 3
    y_share: Zeroizing<[u8; 32]>,
    witness_signing_key: Zeroizing<[u8; 32]>,
    pub simulated_mitm_delay: Duration,
    pub traitor_corrupt_output: bool,
}

pub struct ChipHardwareResponse {
    pub brand: ChipBrand,
    pub x_coord: u8,
    pub blinded_partial_output: [u8; 32],
    pub mathematical_witness: [u8; 48],
    pub observed_latency: Duration,
}

impl IsolatedHardwareChip {
    pub fn provision(brand: ChipBrand, x_coord: u8, y_share: [u8; 32], witness_signing_key: [u8; 32]) -> Self {
        Self {
            brand,
            x_coord,
            y_share: Zeroizing::new(y_share),
            witness_signing_key: Zeroizing::new(witness_signing_key),
            simulated_mitm_delay: Duration::ZERO,
            traitor_corrupt_output: false,
        }
    }

    /// El chip recibe SOLO el dato ya disfrazado por software (nunca ve la entrada real)
    /// y devuelve su calculo parcial + un testigo matematico verificable.
    pub fn execute_blind_operation(&self, challenge: &[u8; 16], blinded_input: &[u8; 32]) -> ChipHardwareResponse {
        let t0 = Instant::now();
        if !self.simulated_mitm_delay.is_zero() {
            std::thread::sleep(self.simulated_mitm_delay);
        }

        // Firma testigo honesta sobre (challenge || blinded_input || x_coord || y_share)
        let wk = hmac::Key::new(hmac::HMAC_SHA384, &*self.witness_signing_key);
        let mut w_msg = Vec::with_capacity(16 + 32 + 1 + 32);
        w_msg.extend_from_slice(challenge);
        w_msg.extend_from_slice(blinded_input);
        w_msg.push(self.x_coord);
        w_msg.extend_from_slice(&*self.y_share);
        let tag = hmac::sign(&wk, &w_msg);
        let mut mathematical_witness = [0u8; 48];
        mathematical_witness.copy_from_slice(tag.as_ref());

        let mut partial = [0u8; 32];
        for i in 0..32 {
            partial[i] = blinded_input[i] ^ self.y_share[i];
        }
        if self.traitor_corrupt_output {
            partial[0] ^= 0xFF; // El chip traidor altera el resultado sin poder falsificar el testigo
        }

        ChipHardwareResponse {
            brand: self.brand,
            x_coord: self.x_coord,
            blinded_partial_output: partial,
            mathematical_witness,
            observed_latency: t0.elapsed(),
        }
    }
}

/// Divide la clave maestra en 3 fragmentos Shamir 2-de-3 sobre GF(256)
pub fn split_master_secret_2_of_3(master: &[u8; 32]) -> Result<[[u8; 32]; 3], &'static str> {
    let mut slope = Zeroizing::new([0u8; 32]);
    SystemRandom::new().fill(&mut *slope).map_err(|_| "ERR_RNG")?;
    let mut shares = [[0u8; 32]; 3];
    for idx in 0..3u8 {
        let x = idx + 1;
        for b in 0..32 {
            shares[idx as usize][b] = master[b] ^ gf256_mul(slope[b], x);
        }
    }
    Ok(shares)
}

/// Orquestador Anti-Traidor: Disfraza -> Ejecuta en 2-de-3 chips distintos -> Verifica Soplon de Latencia
/// -> Verifica Testigos Matematicos -> Interpola Lagrange GF(256) -> Des-disfraza en Software.
pub fn execute_anti_traitor_pipeline(
    plaintext_input: &[u8; 32],
    chips: [&IsolatedHardwareChip; 2],
    expected_witness_keys: [&[u8; 32]; 2],
    max_allowed_latency: Duration,
    sentinel: &mut ColdBootRamSentinel,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if chips[0].brand == chips[1].brand || chips[0].x_coord == chips[1].x_coord {
        sentinel.emergency_purge_ram_key();
        return Err("ERR_SAME_CHIP_VENDOR_MONOCULTURE_BLOCKED");
    }

    // 1. Disfrazar la entrada en software antes de tocar el hardware
    let rng = SystemRandom::new();
    let mut blind_mask = Zeroizing::new([0u8; 32]);
    let mut challenge = [0u8; 16];
    rng.fill(&mut *blind_mask).map_err(|_| "ERR_RNG")?;
    rng.fill(&mut challenge).map_err(|_| "ERR_RNG")?;

    let mut blinded_input = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        blinded_input[i] = plaintext_input[i] ^ blind_mask[i];
    }

    // 2. Ejecutar en ambos chips de marcas distintas y auditar latencia ("Soplon") + testigo matematico
    let mut responses = Vec::with_capacity(2);
    let mut seen_brands = HashSet::new();
    for idx in 0..2 {
        let resp = chips[idx].execute_blind_operation(&challenge, &blinded_input);
        if !seen_brands.insert(resp.brand) {
            sentinel.emergency_purge_ram_key();
            return Err("ERR_DUPLICATE_CHIP_BRAND");
        }
        // Soplon de latencia: si un MITM fisico retrasa el bus -> purga RAM inmediata
        if resp.observed_latency > max_allowed_latency {
            sentinel.emergency_purge_ram_key();
            return Err("ERR_HARDWARE_LATENCY_SNITCH_MITM_DETECTED_RAM_PURGED");
        }
        // Verificar testigo matematico irrefutable del chip
        let wk = hmac::Key::new(hmac::HMAC_SHA384, expected_witness_keys[idx]);
        let mut w_msg = Vec::with_capacity(16 + 32 + 1 + 32);
        w_msg.extend_from_slice(&challenge);
        w_msg.extend_from_slice(&*blinded_input);
        w_msg.push(resp.x_coord);
        for b in 0..32 {
            w_msg.push(resp.blinded_partial_output[b] ^ blinded_input[b]);
        }
        let expected_tag = hmac::sign(&wk, &w_msg);
        if expected_tag.as_ref().ct_eq(&resp.mathematical_witness).unwrap_u8() != 1 {
            sentinel.emergency_purge_ram_key();
            return Err("ERR_TRAITOR_CHIP_INVALID_MATHEMATICAL_WITNESS_RAM_PURGED");
        }
        responses.push(resp);
    }

    // 3. Interpolacion de Lagrange en x=0 sobre GF(256) y des-disfrazado en software
    let (x0, x1) = (responses[0].x_coord, responses[1].x_coord);
    let l0 = gf256_mul(x1, gf256_inv(x1 ^ x0));
    let l1 = gf256_mul(x0, gf256_inv(x0 ^ x1));

    let mut unblinded_result = Zeroizing::new([0u8; 32]);
    for b in 0..32 {
        let y0 = responses[0].blinded_partial_output[b] ^ blinded_input[b];
        let y1 = responses[1].blinded_partial_output[b] ^ blinded_input[b];
        let k_byte = gf256_mul(y0, l0) ^ gf256_mul(y1, l1);
        unblinded_result[b] = (blinded_input[b] ^ blind_mask[b]) ^ k_byte;
    }
    Ok(unblinded_result)
}
