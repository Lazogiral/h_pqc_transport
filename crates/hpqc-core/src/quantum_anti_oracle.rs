//! Refuerzo Post-Cuantico Libre de Cache y Anti-Oraculo V50.0.0 (#![no_std], #![deny(unsafe_code)])
//! Combina permutacion ARX sin tablas de busqueda (cero fugas de cache L1/L2) con barreras SeqCst
//! y doble inspeccion de minas antipersona antes y despues de la transformacion.

use crate::silicon_torture_v49::{execute_serialized_fence_step, SacrificialRowhammerMinefield};
use core::hint::black_box;
use core::sync::atomic::{fence, Ordering};
use zeroize::Zeroize;

/// Esponja ARX pura de 256 bits sin S-boxes en memoria (inmune a cache-timing y fugas de bus)
#[inline(never)]
pub fn cacheless_quantum_arx_sponge(
    secret_seed: &[u8; 32],
    domain_context: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    let mut minefield = SacrificialRowhammerMinefield::arm(*secret_seed);
    let guarded = minefield.read_guarded_secret()?;

    let mut state = [0u64; 4];
    for i in 0..4 {
        let s_limb = u64::from_le_bytes([
            guarded[i * 8], guarded[i * 8 + 1], guarded[i * 8 + 2], guarded[i * 8 + 3],
            guarded[i * 8 + 4], guarded[i * 8 + 5], guarded[i * 8 + 6], guarded[i * 8 + 7],
        ]);
        let c_limb = u64::from_le_bytes([
            domain_context[i * 8], domain_context[i * 8 + 1], domain_context[i * 8 + 2], domain_context[i * 8 + 3],
            domain_context[i * 8 + 4], domain_context[i * 8 + 5], domain_context[i * 8 + 6], domain_context[i * 8 + 7],
        ]);
        state[i] = black_box(s_limb ^ c_limb);
    }

    // 12 rondas ARX lineales con barrera de memoria SeqCst en cada ronda
    for round in 0..12u64 {
        state[0] = black_box(state[0].wrapping_add(state[1]).wrapping_add(round ^ 0x9E37_79B9_7F4A_7C15));
        state[3] = black_box((state[3] ^ state[0]).rotate_left(16));
        state[2] = black_box(state[2].wrapping_add(state[3]));
        state[1] = black_box((state[1] ^ state[2]).rotate_left(12));
        state[0] = black_box(state[0].wrapping_add(state[1]));
        state[3] = black_box((state[3] ^ state[0]).rotate_left(8));
        state[2] = black_box(state[2].wrapping_add(state[3]));
        state[1] = black_box((state[1] ^ state[2]).rotate_left(7));
        fence(Ordering::SeqCst);
    }

    // Segunda verificacion de minas antipersona tras el calculo
    let _ = minefield.read_guarded_secret()?;

    let mut raw_out = [0u8; 32];
    for i in 0..4 {
        let bytes = state[i].to_le_bytes();
        raw_out[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
    }
    state.zeroize();
    Ok(execute_serialized_fence_step(&raw_out, 0x3B))
}
