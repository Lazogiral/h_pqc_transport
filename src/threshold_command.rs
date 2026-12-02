//! Autorización de Mando Multi-Firma Post-Cuántica M-de-N (Ed25519 + ML-DSA-87)
//! Impide que un único operador o estación comprometida autorice órdenes estratégicas.

use crate::handshake::{HybridNodeIdentity, HybridSignature};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct AuthorityPublicKey {
    pub node_id: [u8; 48],
    pub ed25519_pk: Vec<u8>,
    pub mldsa_pk: Vec<u8>,
}

impl AuthorityPublicKey {
    pub fn from_identity(id: &HybridNodeIdentity) -> Self {
        Self {
            node_id: id.node_id(),
            ed25519_pk: id.ed25519_pk_bytes.clone(),
            mldsa_pk: id.mldsa_pk_bytes.clone(),
        }
    }
}

pub struct ThresholdCosignature {
    pub signer_node_id: [u8; 48],
    pub signature: HybridSignature,
}

pub struct MultiSigCommandOrder {
    pub mission_id: u64,
    pub command_seq: u64,
    pub expires_at_unix: u64,
    pub payload: Vec<u8>,
    pub cosignatures: Vec<ThresholdCosignature>,
}

impl MultiSigCommandOrder {
    fn build_digest_payload(mission_id: u64, command_seq: u64, expires_at_unix: u64, payload: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(36 + payload.len());
        msg.extend_from_slice(b"HPQC-MULTISIG-ORDER-V10");
        msg.extend_from_slice(&mission_id.to_be_bytes());
        msg.extend_from_slice(&command_seq.to_be_bytes());
        msg.extend_from_slice(&expires_at_unix.to_be_bytes());
        msg.extend_from_slice(payload);
        msg
    }

    pub fn new(mission_id: u64, command_seq: u64, ttl_secs: u64, payload: &[u8]) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        Self {
            mission_id,
            command_seq,
            expires_at_unix: now.saturating_add(ttl_secs),
            payload: payload.to_vec(),
            cosignatures: Vec::new(),
        }
    }

    pub fn add_cosignature(&mut self, signer: &HybridNodeIdentity) {
        let msg = Self::build_digest_payload(self.mission_id, self.command_seq, self.expires_at_unix, &self.payload);
        self.cosignatures.push(ThresholdCosignature {
            signer_node_id: signer.node_id(),
            signature: signer.sign_transcript(&msg),
        });
    }

    /// Verifica quórum estricto M-de-N sin firmas duplicadas ni firmantes fuera del consejo
    pub fn verify_quorum(
        &self,
        council: &[AuthorityPublicKey],
        required_m: usize,
        expected_mission_id: u64,
        last_executed_seq: &mut u64,
    ) -> Result<&[u8], &'static str> {
        if required_m == 0 || required_m > council.len() {
            return Err("ERR_INVALID_QUORUM_THRESHOLD");
        }
        if self.mission_id != expected_mission_id {
            return Err("ERR_WRONG_MISSION_ID");
        }
        if self.command_seq <= *last_executed_seq {
            return Err("ERR_MULTISIG_REPLAY_DETECTED");
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        if now > self.expires_at_unix {
            return Err("ERR_MULTISIG_ORDER_EXPIRED");
        }

        let msg = Self::build_digest_payload(self.mission_id, self.command_seq, self.expires_at_unix, &self.payload);
        let mut distinct_valid_signers: HashSet<[u8; 48]> = HashSet::new();

        for cosig in &self.cosignatures {
            if distinct_valid_signers.contains(&cosig.signer_node_id) {
                continue; // Ignora firmas duplicadas del mismo comandante
            }
            let Some(auth) = council.iter().find(|a| a.node_id == cosig.signer_node_id) else {
                continue; // Ignora firmantes no pertenecientes al consejo
            };
            if HybridNodeIdentity::verify_transcript(&auth.ed25519_pk, &auth.mldsa_pk, &msg, &cosig.signature) {
                distinct_valid_signers.insert(cosig.signer_node_id);
            }
        }

        if distinct_valid_signers.len() < required_m {
            return Err("ERR_INSUFFICIENT_POST_QUANTUM_QUORUM");
        }

        *last_executed_seq = self.command_seq;
        Ok(&self.payload)
    }
}
