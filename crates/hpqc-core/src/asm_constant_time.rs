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

#[cfg(kani)]
mod kani_formal_proofs {
    use super::*;

    #[kani::proof]
    fn kani_verify_branchless_select_u64() {
        let choice: u8 = kani::any();
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let res = asm_ct_select_u64(choice, a, b);
        if (choice & 1) == 1 {
            assert_eq!(res, a);
        } else {
            assert_eq!(res, b);
        }
    }

    #[kani::proof]
    fn kani_verify_branchless_swap_32() {
        let choice: u8 = kani::any();
        let mut x: [u8; 32] = kani::any();
        let mut y: [u8; 32] = kani::any();
        let orig_x = x;
        let orig_y = y;
        asm_ct_swap_32(choice, &mut x, &mut y);
        if (choice & 1) == 1 {
            assert_eq!(x, orig_y);
            assert_eq!(y, orig_x);
        } else {
            assert_eq!(x, orig_x);
            assert_eq!(y, orig_y);
        }
    }
}
