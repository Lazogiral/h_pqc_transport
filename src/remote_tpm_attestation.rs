//! Atestación Remota de Integridad de Silicio, Kernel y Binario (TPM 2.0 PCR Quote - V26.0.0)
//! Verifica antes del handshake que el nodo par arranco con firmware, kernel y binario intactos.

use crate::handshake::{HybridNodeIdentity, HybridSignature};
use ring::digest::{digest, SHA384};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub struct TpmPcrBankSnapshot {
    pub pcr0_firmware_sha384: [u8; 48],
    pub pcr2_kernel_sha384: [u8; 48],
    pub pcr7_secure_boot_sha384: [u8; 48],
    pub pcr11_nexus_binary_sha384: [u8; 48],
}

impl TpmPcrBankSnapshot {
    pub fn composite_digest(&self) -> [u8; 48] {
        let mut buf = Vec::with_capacity(48 * 4);
        buf.extend_from_slice(&self.pcr0_firmware_sha384);
        buf.extend_from_slice(&self.pcr2_kernel_sha384);
        buf.extend_from_slice(&self.pcr7_secure_boot_sha384);
        buf.extend_from_slice(&self.pcr11_nexus_binary_sha384);
        let d = digest(&SHA384, &buf);
        let mut out = [0u8; 48];
        out.copy_from_slice(d.as_ref());
        out
    }
}

pub struct RemoteTpmAttestationQuote {
    pub challenge_nonce: [u8; 32],
    pub pcr_snapshot: TpmPcrBankSnapshot,
    pub ak_signature: HybridSignature,
}

impl RemoteTpmAttestationQuote {
    pub fn generate_signed_quote(
        ak_identity: &HybridNodeIdentity,
        challenge_nonce: [u8; 32],
        pcr_snapshot: TpmPcrBankSnapshot,
    ) -> Self {
        let msg = build_quote_transcript(&challenge_nonce, &pcr_snapshot.composite_digest());
        let ak_signature = ak_identity.sign_transcript(&msg);
        Self { challenge_nonce, pcr_snapshot, ak_signature }
    }

    pub fn verify_against_golden_policy(
        &self,
        expected_nonce: &[u8; 32],
        golden_pcr: &TpmPcrBankSnapshot,
        ak_ed25519_pk: &[u8],
        ak_mldsa87_pk: &[u8],
    ) -> Result<(), &'static str> {
        if self.challenge_nonce.ct_eq(expected_nonce).unwrap_u8() != 1 {
            return Err("ERR_ATTESTATION_STALE_NONCE_REPLAY");
        }
        let actual_digest = self.pcr_snapshot.composite_digest();
        let golden_digest = golden_pcr.composite_digest();
        if actual_digest.ct_eq(&golden_digest).unwrap_u8() != 1 {
            return Err("ERR_PCR_MEASURED_BOOT_COMPROMISED_KERNEL_OR_BINARY_TAMPERED");
        }
        let msg = build_quote_transcript(&self.challenge_nonce, &actual_digest);
        if !HybridNodeIdentity::verify_transcript(ak_ed25519_pk, ak_mldsa87_pk, &msg, &self.ak_signature) {
            return Err("ERR_INVALID_TPM_AK_HYBRID_SIGNATURE");
        }
        Ok(())
    }
}

fn build_quote_transcript(nonce: &[u8; 32], composite_pcr: &[u8; 48]) -> Vec<u8> {
    let mut out = Vec::with_capacity(104);
    out.extend_from_slice(b"HPQC-TPM2-PCR-QUOTE-V23");
    out.extend_from_slice(nonce);
    out.extend_from_slice(composite_pcr);
    out
}
