use crate::handshake::{HybridNodeIdentity, HybridSignature};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureDomain {
    HandshakeAuth,
    SovereignCrl,
    BinaryAttestation,
    TacticalCommand,
    CrossDomainBridge,
}

impl SignatureDomain {
    pub fn domain_tag(&self) -> &'static [u8] {
        match self {
            Self::HandshakeAuth => b"HPQC-V7-DOM::HANDSHAKE_AUTH::",
            Self::SovereignCrl => b"HPQC-V7-DOM::SOVEREIGN_CRL::",
            Self::BinaryAttestation => b"HPQC-V7-DOM::BINARY_ATTEST::",
            Self::TacticalCommand => b"HPQC-V7-DOM::TACTICAL_CMD::",
            Self::CrossDomainBridge => b"HPQC-V7-DOM::RED_BLACK_BRIDGE::",
        }
    }
}

pub struct DomainBoundSigner;

impl DomainBoundSigner {
    fn build_canonical_input(domain: SignatureDomain, payload: &[u8]) -> Vec<u8> {
        let tag = domain.domain_tag();
        let mut buf = Vec::with_capacity(tag.len() + 8 + payload.len());
        buf.extend_from_slice(tag);
        buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    pub fn sign_in_domain(id: &HybridNodeIdentity, domain: SignatureDomain, payload: &[u8]) -> HybridSignature {
        let canonical = Self::build_canonical_input(domain, payload);
        id.sign_transcript(&canonical)
    }

    pub fn verify_in_domain(ed_pk: &[u8], mldsa_pk: &[u8], domain: SignatureDomain, payload: &[u8], sig: &HybridSignature) -> bool {
        let canonical = Self::build_canonical_input(domain, payload);
        HybridNodeIdentity::verify_transcript(ed_pk, mldsa_pk, &canonical, sig)
    }
}
