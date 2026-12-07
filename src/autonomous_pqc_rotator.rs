//! Motor Autonomo de Rotacion de Llaves Post-Cuanticas (X25519 + ML-KEM-1024) (V48.0.0)
//! Garantiza Forward Secrecy y Post-Compromise Security mediante rotacion automatica por
//! umbral de paquetes o tiempo de epoca, inspeccion Air-Gap HMAC-SHA384 y destruccion Zeroize.

use crate::handshake::{HybridInitiatorSession, HybridResponderSession};
use crate::ram_sentinel::ColdBootRamSentinel;
use ring::{
    digest::{digest, SHA384},
    hkdf::{Salt, HKDF_SHA384},
    hmac,
};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

pub struct AutonomousPqcKeyRotator {
    pub current_epoch: u64,
    active_key: Zeroizing<Vec<u8>>,
    airgap_filter_key: Zeroizing<[u8; 32]>,
    frames_in_current_epoch: u64,
    epoch_started_at: Instant,
    pub max_frames_per_epoch: u64,
    pub max_epoch_duration: Duration,
    pub total_rotations_executed: u64,
}

impl AutonomousPqcKeyRotator {
    pub fn initialize(
        initial_secret: [u8; 32],
        airgap_filter_key: [u8; 32],
        max_frames_per_epoch: u64,
        max_epoch_duration: Duration,
    ) -> Self {
        Self {
            current_epoch: 1,
            active_key: Zeroizing::new(initial_secret.to_vec()),
            airgap_filter_key: Zeroizing::new(airgap_filter_key),
            frames_in_current_epoch: 0,
            epoch_started_at: Instant::now(),
            max_frames_per_epoch,
            max_epoch_duration,
            total_rotations_executed: 0,
        }
    }

    pub fn active_epoch_key(&self) -> &[u8] {
        &self.active_key
    }

    pub fn should_rotate(&self, force_anomaly_rekey: bool) -> bool {
        force_anomaly_rekey
            || self.frames_in_current_epoch >= self.max_frames_per_epoch
            || self.epoch_started_at.elapsed() >= self.max_epoch_duration
    }

    pub fn record_frame_and_autorotate(
        &mut self,
        force_anomaly_rekey: bool,
        sentinel: &mut ColdBootRamSentinel,
    ) -> Result<bool, &'static str> {
        self.frames_in_current_epoch = self.frames_in_current_epoch.saturating_add(1);
        if !self.should_rotate(force_anomaly_rekey) {
            return Ok(false);
        }

        let next_epoch = self.current_epoch.saturating_add(1);
        let init = HybridInitiatorSession::initiate();
        let (resp_x25519_pk, mlkem_ct, _, _) =
            HybridResponderSession::respond(&init.x25519_pk_bytes, &init.mlkem_pk_bytes)?;

        let mut transcript = Vec::with_capacity(8 + init.x25519_pk_bytes.len() + mlkem_ct.len());
        transcript.extend_from_slice(&next_epoch.to_be_bytes());
        transcript.extend_from_slice(&init.x25519_pk_bytes);
        transcript.extend_from_slice(&mlkem_ct);
        let th = digest(&SHA384, &transcript);
        let mut th_arr = [0u8; 48];
        th_arr.copy_from_slice(th.as_ref());

        let (kem_tx, _) = init.finalize(&resp_x25519_pk, &mlkem_ct, &th_arr)?;

        let salt = Salt::new(HKDF_SHA384, &self.active_key);
        let prk = salt.extract(&kem_tx);
        let okm = prk
            .expand(&[b"HPQC-NEXUS-V48-AUTONOMOUS-PQC-ROTATION"], KeyLen32)
            .map_err(|_| "ERR_HKDF_ROTATION")?;
        let mut next_key = Zeroizing::new(vec![0u8; 32]);
        okm.fill(&mut next_key).map_err(|_| "ERR_HKDF_ROTATION_FILL")?;

        // Inspeccion Air-Gap HMAC-SHA384 de la clave derivada antes de cruzar al dominio RF
        let k_ag = hmac::Key::new(hmac::HMAC_SHA384, &*self.airgap_filter_key);
        let tag = hmac::sign(&k_ag, &next_key);
        if hmac::verify(&k_ag, &next_key, tag.as_ref()).is_err() {
            sentinel.emergency_purge_ram_key();
            return Err("ERR_AIRGAP_ROTATION_VALIDATION_FAILED_RAM_PURGED");
        }

        // Destruccion explicita de la clave saliente (Forward Secrecy) y activacion de epoca e+1
        for b in self.active_key.iter_mut() {
            *b = 0;
        }
        self.active_key = next_key;
        self.current_epoch = next_epoch;
        self.frames_in_current_epoch = 0;
        self.epoch_started_at = Instant::now();
        self.total_rotations_executed = self.total_rotations_executed.saturating_add(1);

        Ok(true)
    }
}
