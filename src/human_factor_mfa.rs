//! Mitigación del Factor Humano: MFA Físico (YubiKey/TPM), Bloqueo Solo-Lectura
//! con Desbloqueo Remoto del Mando Central y Derivación de Llave LUKS Capa Cero.

use crate::handshake::{HybridNodeIdentity, HybridSignature};
use ring::{hkdf, hmac, rand::{SecureRandom, SystemRandom}};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeOperationalMode {
    ActiveCombat,
    ReadOnlyQuarantine,
    CryptographicallyWiped,
}

/// Desafío-Respuesta de Token Físico (YubiKey HMAC-SHA1/SHA384 o Smartcard PIV)
pub struct PhysicalMfaToken {
    token_secret: Zeroizing<[u8; 32]>,
    pub hardware_serial: [u8; 8],
}

impl PhysicalMfaToken {
    pub fn provision(hardware_serial: [u8; 8], token_secret: [u8; 32]) -> Self {
        Self {
            token_secret: Zeroizing::new(token_secret),
            hardware_serial,
        }
    }

    pub fn sign_presence_challenge(&self, challenge: &[u8; 32]) -> [u8; 48] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, &*self.token_secret);
        let tag = hmac::sign(&key, challenge);
        let mut out = [0u8; 48];
        out.copy_from_slice(tag.as_ref());
        out
    }

    pub fn verify_presence_response(&self, challenge: &[u8; 32], response: &[u8; 48]) -> bool {
        let expected = self.sign_presence_challenge(challenge);
        expected.ct_eq(response).unwrap_u8() == 1
    }
}

/// Derivación de Llave Maestra LUKS Capa Cero: HKDF-SHA384(TPM_SRK || Operator_PIN || Token_Resp)
pub fn derive_zero_layer_luks_key(
    tpm_srk: &[u8; 32],
    operator_pin: &[u8],
    token_signature: &[u8; 48],
) -> Zeroizing<[u8; 64]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + operator_pin.len() + 48));
    ikm.extend_from_slice(tpm_srk);
    ikm.extend_from_slice(operator_pin);
    ikm.extend_from_slice(token_signature);

    let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, b"HPQC-NEXUS-V13-LUKS-ZERO-LAYER");
    let prk = salt.extract(&ikm);
    struct LuksKey64;
    impl hkdf::KeyType for LuksKey64 { fn len(&self) -> usize { 64 } }
    let okm = prk.expand(&[b"DM-CRYPT-XTS-PLAIN64-512"], LuksKey64).unwrap();
    let mut luks_key = Zeroizing::new([0u8; 64]);
    okm.fill(&mut *luks_key).unwrap();
    luks_key
}

/// Controlador de Cuarentena Solo-Lectura y Recuperación Remota Firmada por Mando Central
pub struct SovereignLifelineController {
    pub mode: NodeOperationalMode,
    pub mission_id: u64,
    pub recovery_nonce: [u8; 16],
}

impl SovereignLifelineController {
    pub fn new(mission_id: u64) -> Self {
        let mut nonce = [0u8; 16];
        let _ = SystemRandom::new().fill(&mut nonce);
        Self {
            mode: NodeOperationalMode::ActiveCombat,
            mission_id,
            recovery_nonce: nonce,
        }
    }

    /// Si falla el pulso de vida, degrada a Solo-Lectura (bloquea emisión TX hasta orden del HQ)
    pub fn trigger_missed_pulse_quarantine(&mut self) {
        if self.mode == NodeOperationalMode::ActiveCombat {
            self.mode = NodeOperationalMode::ReadOnlyQuarantine;
        }
    }

    pub fn can_transmit_classified_data(&self) -> bool {
        self.mode == NodeOperationalMode::ActiveCombat
    }

    /// Desbloqueo remoto autenticado con firma dual Ed25519 + ML-DSA-87 del Mando Central
    pub fn authorize_hq_recovery(
        &mut self,
        hq_ed_pk: &[u8],
        hq_mldsa_pk: &[u8],
        sig: &HybridSignature,
    ) -> Result<(), &'static str> {
        if self.mode == NodeOperationalMode::CryptographicallyWiped {
            return Err("ERR_NODE_PERMANENTLY_WIPED");
        }
        let mut msg = Vec::with_capacity(40);
        msg.extend_from_slice(b"HPQC-HQ-RECOVERY-V13");
        msg.extend_from_slice(&self.mission_id.to_be_bytes());
        msg.extend_from_slice(&self.recovery_nonce);

        if !HybridNodeIdentity::verify_transcript(hq_ed_pk, hq_mldsa_pk, &msg, sig) {
            return Err("ERR_INVALID_HQ_RECOVERY_SIGNATURE");
        }
        self.mode = NodeOperationalMode::ActiveCombat;
        let _ = SystemRandom::new().fill(&mut self.recovery_nonce);
        Ok(())
    }
}
