use crate::handshake::{HybridNodeIdentity, HybridSignature};
use ring::digest::{digest, SHA384};
use std::collections::HashSet;

pub type NodeFingerprint = [u8; 48];

pub fn compute_node_fingerprint(ed25519_pk: &[u8], mldsa_pk: &[u8]) -> NodeFingerprint {
    let mut buf = Vec::with_capacity(ed25519_pk.len() + mldsa_pk.len());
    buf.extend_from_slice(ed25519_pk);
    buf.extend_from_slice(mldsa_pk);
    let d = digest(&SHA384, &buf);
    let mut fp = [0u8; 48];
    fp.copy_from_slice(d.as_ref());
    fp
}

pub struct SignedCrl {
    pub crl_seq: u64,
    pub revoked_fingerprints: Vec<NodeFingerprint>,
    pub authority_signature: HybridSignature,
}

impl SignedCrl {
    fn canonical_bytes(crl_seq: u64, fps: &[NodeFingerprint]) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + fps.len() * 48);
        out.extend_from_slice(b"HPQC-CRL-V6.1");
        out.extend_from_slice(&crl_seq.to_be_bytes());
        for fp in fps { out.extend_from_slice(fp); }
        out
    }
    pub fn issue(authority: &HybridNodeIdentity, crl_seq: u64, revoked_fingerprints: Vec<NodeFingerprint>) -> Self {
        let msg = Self::canonical_bytes(crl_seq, &revoked_fingerprints);
        let authority_signature = authority.sign_transcript(&msg);
        Self { crl_seq, revoked_fingerprints, authority_signature }
    }
}

pub struct SovereignRevocationRegistry {
    authority_ed25519_pk: Vec<u8>,
    authority_mldsa_pk: Vec<u8>,
    current_crl_seq: u64,
    revoked_set: HashSet<NodeFingerprint>,
}

impl SovereignRevocationRegistry {
    pub fn new(authority_ed25519_pk: Vec<u8>, authority__mldsa_pk: Vec<u8>) -> Self {
        Self { authority_ed25519_pk, authority_mldsa_pk: authority__mldsa_pk, current_crl_seq: 0, revoked_set: HashSet::new() }
    }
    pub fn apply_signed_crl(&mut self, crl: &SignedCrl) -> Result<(), &'static str> {
        if crl.crl_seq <= self.current_crl_seq { return Err("ERR_CRL_ROLLBACK_DETECTED"); }
        let msg = SignedCrl::canonical_bytes(crl.crl_seq, &crl.revoked_fingerprints);
        if !HybridNodeIdentity::verify_transcript(&self.authority_ed25519_pk, &self.authority_mldsa_pk, &msg, &crl.authority_signature) {
            return Err("ERR_CRL_INVALID_AUTHORITY_SIGNATURE");
        }
        self.current_crl_seq = crl.crl_seq;
        self.revoked_set = crl.revoked_fingerprints.iter().copied().collect();
        Ok(())
    }
    pub fn is_peer_revoked(&self, ed25519_pk: &[u8], mldsa_pk: &[u8]) -> bool {
        self.revoked_set.contains(&compute_node_fingerprint(ed25519_pk, mldsa_pk))
    }
}
