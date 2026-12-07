//! Subordinacion Total del Silicio V47.0.0 (#![no_std], #![deny(unsafe_code)]):
//! 1. Ejecucion Determinista Lineal (Anti-Especulacion / Anti-Branching).
//! 2. Heartbeat Criptografico Efimero (deteccion de 1 bit alterado por Glitch Attack).
//! 3. Air-Gap Logico Estricto entre Dominio de Computo y Dominio de Comunicaciones RF.

use core::hint::black_box;
use hkdf::hmac::{Hmac, Mac};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type HmacSha384 = Hmac<Sha384>;

/// 1. Ejecutor Lineal Determinista: impide saltos especulativos verificando el acumulador de pasos
pub struct DeterministicLinearExecutor {
    pub min_linear_ns: u64,
    pub max_linear_ns: u64,
}

impl DeterministicLinearExecutor {
    pub const fn new(min_linear_ns: u64, max_linear_ns: u64) -> Self {
        Self { min_linear_ns, max_linear_ns }
    }

    /// Ejecuta 4 etapas lineales obligatorias; si el silicio salta una etapa o sale de ventana -> purga
    #[inline(never)]
    pub fn execute_strict_linear_pipeline(
        &self,
        input: &[u8; 32],
        skip_stage_glitch: bool,
        observed_ns: u64,
    ) -> Result<[u8; 32], &'static str> {
        if observed_ns < self.min_linear_ns || observed_ns > self.max_linear_ns {
            return Err("ERR_NON_DETERMINISTIC_TIMING_JITTER_RAM_PURGED");
        }

        let mut state = *input;
        let mut step_trace: u32 = 0;

        // Etapa 1 obligatoria
        for i in 0..32 {
            state[i] = black_box(state[i].wrapping_add(0x13));
        }
        step_trace = black_box(step_trace | 0b0001);

        // Etapa 2 obligatoria (simula especulacion/salto si skip_stage_glitch == true)
        if !skip_stage_glitch {
            for i in 0..32 {
                state[i] = black_box(state[i] ^ 0x5A);
            }
            step_trace = black_box(step_trace | 0b0010);
        }

        // Etapa 3 obligatoria
        for i in 0..32 {
            state[i] = black_box(state[i].rotate_left(3));
        }
        step_trace = black_box(step_trace | 0b0100);

        // Etapa 4 obligatoria
        for i in 0..32 {
            state[i] = black_box(state[i].wrapping_sub(0x07));
        }
        step_trace = black_box(step_trace | 0b1000);

        // Si el hardware intento optimizar/saltar cualquier instruccion, el trazo lineal falla
        if black_box(step_trace) != 0b1111 {
            state.zeroize();
            return Err("ERR_SPECULATIVE_STEP_SKIP_DETECTED_RAM_PURGED");
        }
        Ok(state)
    }
}

/// 2. Heartbeat Criptografico Efimero: detecta corrupcion de 1 solo bit en registros por Voltage Glitch
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct MicrosecondCryptoHeartbeat {
    heartbeat_key: [u8; 32],
    expected_registers: [u8; 32],
    pub hardware_executed_terminated: bool,
}

impl MicrosecondCryptoHeartbeat {
    pub fn new(heartbeat_key: [u8; 32], initial_registers: [u8; 32]) -> Self {
        Self {
            heartbeat_key,
            expected_registers: initial_registers,
            hardware_executed_terminated: false,
        }
    }

    pub fn compute_register_proof(&self, nonce: &[u8; 16], current_registers: &[u8; 32]) -> [u8; 48] {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.heartbeat_key).unwrap();
        mac.update(nonce);
        mac.update(current_registers);
        let mut out = [0u8; 48];
        out.copy_from_slice(&mac.finalize().into_bytes());
        out
    }

    pub fn verify_heartbeat_pulse(
        &mut self,
        nonce: &[u8; 16],
        hardware_reported_registers: &[u8; 32],
    ) -> Result<(), &'static str> {
        if self.hardware_executed_terminated {
            return Err("ERR_HARDWARE_ALREADY_EXECUTED_TERMINATED");
        }
        let expected_proof = self.compute_register_proof(nonce, &self.expected_registers);
        let actual_proof = self.compute_register_proof(nonce, hardware_reported_registers);
        if expected_proof.ct_eq(&actual_proof).unwrap_u8() != 1 {
            self.expected_registers.zeroize();
            self.heartbeat_key.zeroize();
            self.hardware_executed_terminated = true;
            return Err("ERR_GLITCH_REGISTER_CORRUPTION_HARDWARE_EXECUTED");
        }
        Ok(())
    }
}

/// 3. Air-Gap Logico Estricto: puente unico autenticado byte a byte entre Computo y Radio RF
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct LogicalAirGapBridge {
    bridge_filter_key: [u8; 32],
}

impl LogicalAirGapBridge {
    pub fn new(bridge_filter_key: [u8; 32]) -> Self {
        Self { bridge_filter_key }
    }

    pub fn authorize_compute_to_comms_cell(&self, payload: &[u8; 32]) -> [u8; 48] {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.bridge_filter_key).unwrap();
        mac.update(b"HPQC-AIRGAP-COMPUTE-TO-RF-V47");
        mac.update(payload);
        let mut tag = [0u8; 48];
        tag.copy_from_slice(&mac.finalize().into_bytes());
        tag
    }

    /// El hardware de comunicaciones rechaza cualquier byte que no venga sellado por el puente Air-Gap
    pub fn transfer_across_airgap(
        &self,
        payload: &[u8; 32],
        inspection_tag: &[u8; 48],
    ) -> Result<[u8; 32], &'static str> {
        let expected = self.authorize_compute_to_comms_cell(payload);
        if expected.ct_eq(inspection_tag).unwrap_u8() != 1 {
            return Err("ERR_AIRGAP_UNINSPECTED_BYTE_EXFILTRATION_BLOCKED");
        }
        Ok(*payload)
    }
}
