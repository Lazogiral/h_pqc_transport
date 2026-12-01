use crate::domain_signer::{DomainBoundSigner, SignatureDomain};
use crate::handshake::{HybridNodeIdentity, HybridSignature};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct TacticalCommandEnvelope {
    pub mission_id: u64,
    pub command_seq: u64,
    pub expires_at_unix: u64,
    pub order_payload: Vec<u8>,
    pub command_sig: HybridSignature,
}

impl TacticalCommandEnvelope {
    fn canonical_bytes(mission_id: u64, seq: u64, exp: u64, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(32 + payload.len());
        b.extend_from_slice(&mission_id.to_be_bytes());
        b.extend_from_slice(&seq.to_be_bytes());
        b.extend_from_slice(&exp.to_be_bytes());
        b.extend_from_slice(payload);
        b
    }
    pub fn issue(commander: &HybridNodeIdentity, mission_id: u64, command_seq: u64, ttl_secs: u64, order_payload: &[u8]) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let expires_at_unix = now.saturating_add(ttl_secs);
        let msg = Self::canonical_bytes(mission_id, command_seq, expires_at_unix, order_payload);
        let command_sig = DomainBoundSigner::sign_in_domain(commander, SignatureDomain::TacticalCommand, &msg);
        Self { mission_id, command_seq, expires_at_unix, order_payload: order_payload.to_vec(), command_sig }
    }
    pub fn verify_and_execute(&self, cmd_ed_pk: &[u8], cmd_pq_pk: &[u8], expected_mission: u64, last_seq: &mut u64) -> Result<&[u8], &'static str> {
        if self.mission_id != expected_mission { return Err("ERR_WRONG_MISSION_ID"); }
        if self.command_seq <= *last_seq { return Err("ERR_COMMAND_REPLAY_DETECTED"); }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        if now > self.expires_at_unix { return Err("ERR_TACTICAL_ORDER_EXPIRED"); }
        let msg = Self::canonical_bytes(self.mission_id, self.command_seq, self.expires_at_unix, &self.order_payload);
        if !DomainBoundSigner::verify_in_domain(cmd_ed_pk, cmd_pq_pk, SignatureDomain::TacticalCommand, &msg, &self.command_sig) {
            return Err("ERR_TACTICAL_ORDER_FORGED_OR_MODIFIED");
        }
        *last_seq = self.command_seq;
        Ok(&self.order_payload)
    }
}
