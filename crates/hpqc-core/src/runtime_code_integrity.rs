//! Refuerzo #1 (V54.0.0): Atestacion Continua de Integridad del Codigo en Ejecucion
//! y Canario Dinamico de Flujo por Llamada (#![no_std], #![deny(unsafe_code)]).

use core::hint::black_box;
use core::sync::atomic::{fence, Ordering};
use hkdf::hmac::{Hmac, Mac};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type HmacSha384 = Hmac<Sha384>;

/// Canario dinamico por invocacion: detecta desbordamientos o saltos de flujo por laser/glitch
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct DynamicCallCanary {
    expected_token: [u8; 32],
    active_token: [u8; 32],
}

impl DynamicCallCanary {
    pub fn arm(seed: &[u8; 32], call_counter: u64) -> Self {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(seed).unwrap();
        mac.update(b"HPQC-DYNAMIC-CALL-CANARY-V54");
        mac.update(&call_counter.to_be_bytes());
        let dig = mac.finalize().into_bytes();
        let mut tok = [0u8; 32];
        tok.copy_from_slice(&dig[..32]);
        Self { expected_token: tok, active_token: tok }
    }

    pub fn corrupt_for_test(&mut self) {
        self.active_token[11] ^= 0x80;
    }

    pub fn verify_on_exit(&self) -> Result<(), &'static str> {
        fence(Ordering::SeqCst);
        if black_box(self.active_token).ct_eq(&self.expected_token).unwrap_u8() != 1 {
            return Err("ERR_DYNAMIC_CALL_CANARY_SMASHED_FLOW_HIJACK_DETECTED");
        }
        Ok(())
    }
}

/// Centinela continuo del segmento de codigo/constantes criticas residentes en RAM
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct RuntimeCodeIntegritySentinel {
    attest_key: [u8; 32],
    baseline_code_mac: [u8; 48],
}

impl RuntimeCodeIntegritySentinel {
    pub fn seal_code_segment(attest_key: [u8; 32], critical_code_bytes: &[u8]) -> Self {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&attest_key).unwrap();
        mac.update(b"HPQC-RUNTIME-TEXT-INTEGRITY-V54");
        mac.update(critical_code_bytes);
        let mut baseline = [0u8; 48];
        baseline.copy_from_slice(&mac.finalize().into_bytes());
        Self { attest_key, baseline_code_mac: baseline }
    }

    /// Re-calcula la huella HMAC-SHA384 del codigo en memoria antes de cada operacion critica
    pub fn verify_live_code_unmodified(&self, current_code_bytes: &[u8]) -> Result<(), &'static str> {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.attest_key).unwrap();
        mac.update(b"HPQC-RUNTIME-TEXT-INTEGRITY-V54");
        mac.update(current_code_bytes);
        let live = mac.finalize().into_bytes();
        fence(Ordering::SeqCst);
        if live.as_slice().ct_eq(&self.baseline_code_mac).unwrap_u8() != 1 {
            return Err("ERR_RUNTIME_CODE_PATCHED_IN_RAM_LASER_OR_ROWHAMMER_DETECTED");
        }
        Ok(())
    }
}
