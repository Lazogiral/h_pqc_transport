//! Defensa SCA "Piedra Negra" (V99.0.0):
//! 1. Capa Logica: Enmascaramiento Aritmetico Modular (k + m mod 256) con rotacion de mascara
//!    y borrado volátil inmediato (`zeroize`) de vistas temporales en pila.
//! 2. Capa Electrica: Carga fantasma balanceada + instrucciones dummy sin saltos condicionales.

use core::sync::atomic::{compiler_fence, Ordering};
use zeroize::Zeroize;

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ArithmeticMaskedRegister32 {
    masked_reg: [u8; 32],
    mask: [u8; 32],
}

impl ArithmeticMaskedRegister32 {
    /// Carga la llave en registro aplicando suma modular (k + mask mod 256)
    #[inline(never)]
    pub fn load_with_arithmetic_mask(secret_key: &[u8; 32], fresh_mask: &[u8; 32]) -> Self {
        let mut masked_reg = [0u8; 32];
        for i in 0..32 {
            masked_reg[i] = core::hint::black_box(secret_key[i].wrapping_add(fresh_mask[i]));
        }
        Self { masked_reg, mask: *fresh_mask }
    }

    /// Rota la mascara aritmetica sin exponer nunca la llave desnuda en el bus
    #[inline(never)]
    pub fn refresh_mask_in_place(&mut self, delta_mask: &[u8; 32]) {
        for i in 0..32 {
            self.masked_reg[i] = core::hint::black_box(self.masked_reg[i].wrapping_add(delta_mask[i]));
            self.mask[i] = core::hint::black_box(self.mask[i].wrapping_add(delta_mask[i]));
        }
    }

    /// Desenmascara en tiempo constante (masked_reg - mask mod 256)
    #[inline(never)]
    pub fn unmask_constant_time(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = core::hint::black_box(self.masked_reg[i].wrapping_sub(self.mask[i]));
        }
        out
    }

    /// Ejecuta la operacion critica rodeada de instrucciones dummy y carga fantasma balanceada
    /// y destruye `key_view` en la pila inmediatamente despues de operar.
    #[inline(never)]
    pub fn compute_with_active_power_blinding<F>(
        &mut self,
        noise_seed: u64,
        refresh_delta: &[u8; 32],
        op: F,
    ) -> [u8; 32]
    where
        F: FnOnce(&[u8; 32]) -> [u8; 32],
    {
        // Fase 1: Ruido activo previo con carga ALU constante (peso Hamming 50% con 0x55/0xAA)
        let dummy_rounds = 16 + ((noise_seed & 0x0F) as usize);
        let mut phantom_acc: u64 = noise_seed ^ 0x5555_5555_AAAA_AAAA;
        for r in 0..dummy_rounds {
            let pattern = if (r & 1) == 0 { 0x5555_5555_5555_5555u64 } else { 0xAAAA_AAAA_AAAA_AAAAu64 };
            phantom_acc = core::hint::black_box(phantom_acc.rotate_left(7) ^ pattern);
        }

        // Fase 2: Rotar mascara antes de operar, ejecutar funcion critica y borrar vista en pila
        self.refresh_mask_in_place(refresh_delta);
        let mut key_view = self.unmask_constant_time();
        let result = op(&key_view);
        key_view.zeroize();
        core::hint::black_box(&key_view);
        compiler_fence(Ordering::SeqCst);

        // Fase 3: Carga fantasma posterior complementaria para aplanar la traza de salida
        let post_rounds = 32 - dummy_rounds;
        for r in 0..post_rounds {
            phantom_acc = core::hint::black_box(phantom_acc.wrapping_add((r as u64) ^ 0xA5A5_5A5A_A5A5_5A5Au64));
        }
        let _ = core::hint::black_box(phantom_acc);
        result
    }
}
