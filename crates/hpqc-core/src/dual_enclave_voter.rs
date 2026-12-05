//! Consenso Bizantino Dual-Enclave (Split-Brain Hardware Voting - V26.0.0)
//! Impide que un único chip comprometido o afectado por glitching autorice una maniobra crítica.
//! Exige coincidencia exacta en tiempo constante entre Enclave Alfa y Enclave Bravo.

use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub struct IsolatedHardwareEnclaveVoter {
    enclave_domain_secret: [u8; 32],
    pub compromised_lockdown: bool,
}

impl Drop for IsolatedHardwareEnclaveVoter {
    fn drop(&mut self) {
        self.enclave_domain_secret.zeroize();
    }
}

impl IsolatedHardwareEnclaveVoter {
    pub fn new(enclave_domain_secret: [u8; 32]) -> Self {
        Self {
            enclave_domain_secret,
            compromised_lockdown: false,
        }
    }

    pub fn compute_independent_vote_token(
        &self,
        mission_id: u64,
        command_seq: u64,
        verified_command_digest: &[u8; 32],
    ) -> Result<[u8; 32], &'static str> {
        if self.compromised_lockdown {
            return Err("ERR_ENCLAVE_IN_PERMANENT_LOCKDOWN");
        }
        let mut h = Sha384::new();
        h.update(b"HPQC-DUAL-ENCLAVE-BYZANTINE-VOTE-V15");
        h.update(self.enclave_domain_secret);
        h.update(mission_id.to_be_bytes());
        h.update(command_seq.to_be_bytes());
        h.update(verified_command_digest);
        let d = h.finalize();

        let mut token = [0u8; 32];
        token.copy_from_slice(&d[0..32]);
        Ok(token)
    }

    pub fn trigger_lockdown(&mut self) {
        self.compromised_lockdown = true;
        self.enclave_domain_secret.zeroize();
    }
}

/// Comparador Hardware Bizantino: requiere unanimidad 2-de-2 entre Enclave Alfa y Enclave Bravo
pub fn byzantine_hardware_comparator(
    alpha: &mut IsolatedHardwareEnclaveVoter,
    bravo: &mut IsolatedHardwareEnclaveVoter,
    token_alpha: &[u8; 32],
    token_bravo: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    if alpha.compromised_lockdown || bravo.compromised_lockdown {
        alpha.trigger_lockdown();
        bravo.trigger_lockdown();
        return Err("ERR_BYZANTINE_ENCLAVE_ALREADY_LOCKED");
    }
    if token_alpha.ct_eq(&[0u8; 32]).unwrap_u8() == 1 || token_alpha.ct_eq(token_bravo).unwrap_u8() != 1 {
        // Discrepancia detectada (un chip fue hackeado o alterado): purga mutua inmediata
        alpha.trigger_lockdown();
        bravo.trigger_lockdown();
        return Err("ERR_BYZANTINE_SPLIT_BRAIN_DISCREPANCY_MUTUAL_WIPE");
    }
    Ok(*token_alpha)
}
