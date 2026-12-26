use crate::domain_signer::{DomainBoundSigner, SignatureDomain};
use crate::handshake::HybridNodeIdentity;
use crate::shield::AeadEngine;
use ring::hmac;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const HOP_INTERVAL_SECS: u64 = 30;

pub struct TacticalPortHopper {
    hop_key: hmac::Key,
    calibrated_base_step: u64,
    calibrated_at: Instant,
}

impl TacticalPortHopper {
    pub fn new(shared_hop_seed: &[u8; 32]) -> Self {
        Self {
            hop_key: hmac::Key::new(hmac::HMAC_SHA384, shared_hop_seed),
            calibrated_base_step: Self::unix_step(),
            calibrated_at: Instant::now(),
        }
    }

    pub fn new_with_base_step(shared_hop_seed: &[u8; 32], base_step: u64) -> Self {
        Self {
            hop_key: hmac::Key::new(hmac::HMAC_SHA384, shared_hop_seed),
            calibrated_base_step: base_step,
            calibrated_at: Instant::now(),
        }
    }

    fn unix_step() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / HOP_INTERVAL_SECS
    }

    pub fn current_monotonic_step(&self) -> u64 {
        let elapsed_steps = self.calibrated_at.elapsed().as_secs() / HOP_INTERVAL_SECS;
        self.calibrated_base_step.saturating_add(elapsed_steps)
    }

    pub fn compute_epoch_port(&self, epoch_step: u64) -> u16 {
        let tag = hmac::sign(&self.hop_key, &epoch_step.to_be_bytes());
        let raw = u16::from_be_bytes([tag.as_ref()[0], tag.as_ref()[1]]);
        10_000 + (raw % 55_000)
    }

    pub fn active_port(&self) -> u16 {
        self.compute_epoch_port(self.current_monotonic_step())
    }

    /// Devuelve los 3 puertos activos en ventana de gracia [step-1, step, step+1] (+-30s tolerancia)
    pub fn active_port_window(&self) -> [u16; 3] {
        let step = self.current_monotonic_step();
        [
            self.compute_epoch_port(step.saturating_sub(1)),
            self.compute_epoch_port(step),
            self.compute_epoch_port(step.saturating_add(1)),
        ]
    }
}

pub struct RedBlackCrossDomainGuard {
    red_engine: AeadEngine,
    black_engine: AeadEngine,
    bridge_ed_pk: Vec<u8>,
    bridge_pq_pk: Vec<u8>,
}

impl RedBlackCrossDomainGuard {
    pub fn new(red_engine: AeadEngine, black_engine: AeadEngine, bridge_ed_pk: Vec<u8>, bridge_pq_pk: Vec<u8>) -> Self {
        Self { red_engine, black_engine, bridge_ed_pk, bridge_pq_pk }
    }
    pub fn relay_red_to_black(&mut self, red_frame: &[u8], bridge_authority: &HybridNodeIdentity) -> Result<Vec<u8>, &'static str> {
        let plaintext: Zeroizing<Vec<u8>> = self.red_engine.open_frame(red_frame)?;
        let sig = DomainBoundSigner::sign_in_domain(bridge_authority, SignatureDomain::CrossDomainBridge, &plaintext);
        if !DomainBoundSigner::verify_in_domain(&self.bridge_ed_pk, &self.bridge_pq_pk, SignatureDomain::CrossDomainBridge, &plaintext, &sig) {
            return Err("ERR_BRIDGE_DOMAIN_POLICY_VIOLATION");
        }
        self.black_engine.seal_frame(&plaintext)
    }
}
