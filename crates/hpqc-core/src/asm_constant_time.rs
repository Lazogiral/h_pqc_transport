//! Primitivas Criptográficas sin Saltos Condicionales en #![deny(unsafe_code)] (V26.0.0 - Punto A)
//! Inmune a análisis de tiempo/osciloscopio mediante máscaras aritméticas y black_box.

#[inline(never)]
pub fn asm_ct_select_u64(choice: u8, a: u64, b: u64) -> u64 {
    let c = core::hint::black_box((choice & 1) as u64);
    let mask = c.wrapping_neg();
    core::hint::black_box((a & mask) | (b & !mask))
}

#[inline(never)]
pub fn asm_ct_swap_32(choice: u8, x: &mut [u8; 32], y: &mut [u8; 32]) {
    let c = core::hint::black_box(choice & 1);
    let mask = c.wrapping_neg();
    for i in 0..32 {
        let diff = (x[i] ^ y[i]) & mask;
        x[i] ^= diff;
        y[i] ^= diff;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
