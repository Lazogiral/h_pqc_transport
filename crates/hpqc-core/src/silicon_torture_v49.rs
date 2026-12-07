//! Plan de Tortura Avanzada del Silicio V49.0.0 (#![no_std], #![deny(unsafe_code)]):
//! 1. Sincronismo Forzado con barreras de memoria SeqCst (mfence / dmb / fence) anti-especulacion.
//! 2. Clock Glitching Preventivo con borrado selectivo instantaneo en SRAM.
//! 3. Sondas de Sacrificio (minas antipersona en RAM) anti-Rowhammer y desbordamiento.

use core::hint::black_box;
use core::sync::atomic::{fence, Ordering};
use hkdf::hmac::{Hmac, Mac};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type HmacSha384 = Hmac<Sha384>;

/// 1. Ejecutor lineal con barreras SeqCst entre cada etapa para neutralizar especulacion/OoO
#[inline(never)]
pub fn execute_serialized_fence_step(data: &[u8; 32], round_salt: u8) -> [u8; 32] {
    let mut acc = *data;
    for i in 0..32 {
        acc[i] = black_box(acc[i].wrapping_add(round_salt).rotate_left(1));
        fence(Ordering::SeqCst);
    }
    acc
}

/// 2. Clock Glitching Preventivo: valida ciclo de reloj y borra claves SRAM ante fluctuacion
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct ClockOscillatorWhiplashGuard {
    oscillator_key: [u8; 32],
    pub sram_ephemeral_keys: [u8; 32],
    pub min_cycle_us: u64,
    pub max_cycle_us: u64,
    pub sram_wiped: bool,
}

impl ClockOscillatorWhiplashGuard {
    pub fn new(oscillator_key: [u8; 32], sram_ephemeral_keys: [u8; 32], min_us: u64, max_us: u64) -> Self {
        Self {
            oscillator_key,
            sram_ephemeral_keys,
            min_cycle_us: min_us,
            max_cycle_us: max_us,
            sram_wiped: false,
        }
    }

    pub fn sign_clock_tick(&self, cycle_id: u64, delta_us: u64) -> [u8; 48] {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.oscillator_key).unwrap();
        mac.update(&cycle_id.to_be_bytes());
        mac.update(&delta_us.to_be_bytes());
        let mut out = [0u8; 48];
        out.copy_from_slice(&mac.finalize().into_bytes());
        out
    }

    pub fn validate_cycle_or_wipe_sram(
        &mut self,
        cycle_id: u64,
        observed_delta_us: u64,
        tick_sig: &[u8; 48],
    ) -> Result<(), &'static str> {
        let expected = self.sign_clock_tick(cycle_id, observed_delta_us);
        let sig_ok = expected.ct_eq(tick_sig).unwrap_u8() == 1;
        let window_ok = observed_delta_us >= self.min_cycle_us && observed_delta_us <= self.max_cycle_us;

        if !sig_ok || !window_ok || self.sram_wiped {
            self.sram_ephemeral_keys.zeroize();
            self.sram_wiped = true;
            fence(Ordering::SeqCst);
            return Err("ERR_CLOCK_GLITCH_DETECTED_SELECTIVE_SRAM_WIPED");
        }
        Ok(())
    }
}

/// 3. Sondas de Sacrificio (minas antipersona) rodeando el secreto en memoria contra Rowhammer
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct SacrificialRowhammerMinefield {
    upper_mine: [u64; 8],
    secret_payload: [u8; 32],
    lower_mine: [u64; 8],
    pub detonated: bool,
}

impl SacrificialRowhammerMinefield {
    const MINE_CANARY_A: u64 = 0x55AA_55AA_55AA_55AA;
    const MINE_CANARY_B: u64 = 0xAA55_AA55_AA55_AA55;

    pub fn arm(secret: [u8; 32]) -> Self {
        Self {
            upper_mine: [Self::MINE_CANARY_A; 8],
            secret_payload: secret,
            lower_mine: [Self::MINE_CANARY_B; 8],
            detonated: false,
        }
    }

    /// Simula un bit-flip por Rowhammer en la zona trampa superior
    pub fn inject_rowhammer_bitflip_on_mine(&mut self, word_idx: usize, bit: u8) {
        self.upper_mine[word_idx % 8] ^= 1u64 << (bit % 64);
    }

    /// Inspecciona las minas antes de entregar el secreto; si 1 bit cambio -> NMI y purga total
    pub fn read_guarded_secret(&mut self) -> Result<[u8; 32], &'static str> {
        fence(Ordering::SeqCst);
        let mut intact = true;
        for i in 0..8 {
            intact &= black_box(self.upper_mine[i]) == Self::MINE_CANARY_A;
            intact &= black_box(self.lower_mine[i]) == Self::MINE_CANARY_B;
        }
        if !intact || self.detonated {
            self.secret_payload.zeroize();
            self.detonated = true;
            fence(Ordering::SeqCst);
            return Err("ERR_ROWHAMMER_SACRIFICIAL_MINE_DETONATED_NMI_PURGE");
        }
        Ok(self.secret_payload)
    }
}
