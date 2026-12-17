//! Enclavamiento Hardware Anti-Secuestro C (ROP/JOP) y Anti-Voltage-Glitching (V83.0.0)
//! Ningún código externo en C puede activar el actuador sin completar las 3 etapas
//! criptográficas encadenadas. Cualquier salto fuera de orden dispara purga irreversible.

use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;

// Constantes de 64 bits con alta distancia de Hamming (inmunes a bit-flips simples)
pub const INTERLOCK_DISARMED: u64 = 0x55AA_55AA_55AA_55AA;
pub const INTERLOCK_STAGE1_ARMED: u64 = 0x9E37_79B9_7F4A_7C15;
pub const INTERLOCK_STAGE2_PQC_VERIFIED: u64 = 0xC6A4_A793_5BD1_E995;
pub const INTERLOCK_LOCKED_DOWN_TAMPER: u64 = 0xDEAD_BEEF_CAFE_BABE;

pub struct SovereignHardwareInterlock {
    state_word_a: u64,
    state_word_b: u64, // Copia redundante invertida (~state_word_a) contra glitching
    session_nonce: [u8; 32],
    expected_quorum_commit: [u8; 32],
}

impl SovereignHardwareInterlock {
    pub fn new(session_nonce: [u8; 32], expected_quorum_commit: [u8; 32]) -> Self {
        Self {
            state_word_a: INTERLOCK_DISARMED,
            state_word_b: !INTERLOCK_DISARMED,
            session_nonce,
            expected_quorum_commit,
        }
    }

    fn verify_dual_redundant_state(&self, expected: u64) -> bool {
        let a_ok = black_box(self.state_word_a) == expected;
        let b_ok = black_box(self.state_word_b) == !expected;
        let pair_ok = (black_box(self.state_word_a) ^ black_box(self.state_word_b)) == u64::MAX;
        a_ok && b_ok && pair_ok
    }

    fn trigger_irreversible_tamper_lockdown(&mut self) {
        self.state_word_a = INTERLOCK_LOCKED_DOWN_TAMPER;
        self.state_word_b = !INTERLOCK_LOCKED_DOWN_TAMPER;
        self.session_nonce = [0u8; 32];
        self.expected_quorum_commit = [0u8; 32];
        compiler_fence(Ordering::SeqCst);
    }

    /// ETAPA 1: Pre-armado físico del enclave (exige estado inicial limpio)
    pub fn stage1_physical_arm(&mut self, hw_presence_token: &[u8; 32]) -> Result<(), &'static str> {
        if !self.verify_dual_redundant_state(INTERLOCK_DISARMED) {
            self.trigger_irreversible_tamper_lockdown();
            return Err("ERR_INTERLOCK_STATE_CORRUPTED_LOCKDOWN");
        }
        if hw_presence_token.ct_eq(&[0u8; 32]).unwrap_u8() == 1 {
            self.trigger_irreversible_tamper_lockdown();
            return Err("ERR_NULL_HARDWARE_TOKEN_LOCKDOWN");
        }
        self.state_word_a = INTERLOCK_STAGE1_ARMED;
        self.state_word_b = !INTERLOCK_STAGE1_ARMED;
        compiler_fence(Ordering::SeqCst);
        Ok(())
    }

    /// ETAPA 2: Vinculación con el compromiso criptográfico del Quórum Post-Cuántico M-de-N
    pub fn stage2_bind_pqc_quorum(&mut self, verified_quorum_digest: &[u8; 32]) -> Result<(), &'static str> {
        if !self.verify_dual_redundant_state(INTERLOCK_STAGE1_ARMED) {
            self.trigger_irreversible_tamper_lockdown();
            return Err("ERR_C_CONTROL_FLOW_HIJACK_DETECTED_STAGE2");
        }
        if verified_quorum_digest.ct_eq(&self.expected_quorum_commit).unwrap_u8() != 1 {
            self.trigger_irreversible_tamper_lockdown();
            return Err("ERR_INVALID_PQC_QUORUM_COMMIT_LOCKDOWN");
        }
        self.state_word_a = INTERLOCK_STAGE2_PQC_VERIFIED;
        self.state_word_b = !INTERLOCK_STAGE2_PQC_VERIFIED;
        compiler_fence(Ordering::SeqCst);
        Ok(())
    }

    /// ETAPA 3: Emisión de palabra de habilitación física de 64 bits hacia el bus del actuador
    pub fn stage3_release_hardware_actuator(&mut self, command_hash: &[u8; 32]) -> Result<u64, &'static str> {
        if !self.verify_dual_redundant_state(INTERLOCK_STAGE2_PQC_VERIFIED) {
            self.trigger_irreversible_tamper_lockdown();
            return Err("ERR_ROP_JOP_BYPASS_BLOCKED_IRREVERSIBLE_LOCKDOWN");
        }

        let mut h = Sha384::new();
        h.update(b"HPQC-HARDWARE-ACTUATOR-TOKEN-V15");
        h.update(self.session_nonce);
        h.update(self.expected_quorum_commit);
        h.update(command_hash);
        let digest = h.finalize();

        let mut token_bytes = [0u8; 8];
        token_bytes.copy_from_slice(&digest[0..8]);
        let actuator_word = u64::from_be_bytes(token_bytes);

        self.state_word_a = INTERLOCK_DISARMED;
        self.state_word_b = !INTERLOCK_DISARMED;
        self.session_nonce = [0u8; 32];
        compiler_fence(Ordering::SeqCst);

        Ok(actuator_word)
    }

    pub fn is_locked_down(&self) -> bool {
        self.state_word_a == INTERLOCK_LOCKED_DOWN_TAMPER
    }
}

#[cfg(kani)]
mod kani_interlock_proofs {
    use super::*;

    #[kani::proof]
    fn proof_interlock_never_releases_without_stage1_and_stage2() {
        let mut lock = SovereignHardwareInterlock::new(kani::any(), kani::any());
        let cmd: [u8; 32] = kani::any();
        assert!(lock.stage3_release_hardware_actuator(&cmd).is_err());
        assert!(lock.is_locked_down());
    }
}
