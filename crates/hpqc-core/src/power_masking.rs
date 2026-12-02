//! Contramedida Side-Channel DPA/EMA: Enmascaramiento Booleano de Primer Orden
//! y Ecualización de Consumo Eléctrico (Balanced Hamming Weight + Dummy Noise).

use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering};
use zeroize::Zeroize;

/// Secreto de 32 bytes dividido en dos comparticiones booleanas: S = share_a ^ share_b
/// Impide que el bus de memoria o consumo instantáneo revele el peso de Hamming de la clave.
pub struct MaskedSecret32 {
    share_a: [u8; 32],
    share_b: [u8; 32],
}

impl Drop for MaskedSecret32 {
    fn drop(&mut self) {
        self.share_a.zeroize();
        self.share_b.zeroize();
    }
}

impl MaskedSecret32 {
    pub fn from_secret(secret: &[u8; 32], mask_entropy: &[u8; 32]) -> Self {
        let mut share_a = [0u8; 32];
        let share_b = *mask_entropy;
        for i in 0..32 {
            share_a[i] = secret[i] ^ share_b[i];
        }
        Self { share_a, share_b }
    }

    /// Rota las máscaras booleanas sin reconstruir nunca el secreto en claro
    pub fn refresh_masks(&mut self, fresh_entropy: &[u8; 32]) {
        for i in 0..32 {
            self.share_a[i] ^= fresh_entropy[i];
            self.share_b[i] ^= fresh_entropy[i];
        }
    }

    /// Reconstrucción volátil controlada con inyección de ruido de consumo eléctrico
    pub fn reconstruct_with_power_noise(&self, noise_seed: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut dummy_acc = 0xA5u8;
        for i in 0..32 {
            // Operación real + operación señuelo complementaria para equilibrar consumo ALU
            let real_byte = black_box(self.share_a[i]) ^ black_box(self.share_b[i]);
            let decoy_byte = black_box(!real_byte).wrapping_add(black_box(noise_seed[i]));
            dummy_acc = black_box(dummy_acc ^ decoy_byte.rotate_left(3));
            out[i] = black_box(real_byte);
        }
        dummy_acc.zeroize();
        black_box(&dummy_acc);
        compiler_fence(Ordering::SeqCst);
        out
    }
}

/// Enmascaramiento Aritmético (Arithmetic Blinding) para operaciones sobre secretos:
/// Almacena (secret + blind) mod 256 por byte para destruir correlaciones DPA/EMA.
pub struct ArithmeticBlindedSecret32 {
    blinded: [u8; 32],
    blind: [u8; 32],
}

impl Drop for ArithmeticBlindedSecret32 {
    fn drop(&mut self) {
        self.blinded.zeroize();
        self.blind.zeroize();
    }
}

impl ArithmeticBlindedSecret32 {
    pub fn new(secret: &[u8; 32], blind_rng: &[u8; 32]) -> Self {
        let mut blinded = [0u8; 32];
        for i in 0..32 {
            blinded[i] = secret[i].wrapping_add(blind_rng[i]);
        }
        Self { blinded, blind: *blind_rng }
    }

    pub fn unblind(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = self.blinded[i].wrapping_sub(self.blind[i]);
        }
        out
    }
}

/// Sensor de Intrusión de Caja de Faraday (GPIO / Reed Switch / Malla Conductiva)
pub struct FaradayEnclosureSensor {
    pub enclosure_breached: bool,
}

impl FaradayEnclosureSensor {
    pub fn new() -> Self {
        Self { enclosure_breached: false }
    }

    pub fn poll_tamper_pin(&mut self, pin_voltage_high: bool) -> bool {
        if pin_voltage_high {
            self.enclosure_breached = true;
        }
        self.enclosure_breached
    }
}
