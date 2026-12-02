//! Guardia Estricta Anti-Downgrade Post-Cuántico (V14.0.0)
//! Rechaza cualquier intento de negociación solo-clásica o claves PQC truncadas/nulas.

pub const REQUIRED_X25519_PK_LEN: usize = 32;
pub const REQUIRED_MLKEM1024_PK_LEN: usize = 1568;
pub const REQUIRED_ED25519_PK_LEN: usize = 32;
pub const REQUIRED_MLDSA87_PK_LEN: usize = 2592;
pub const REQUIRED_MLDSA87_SIG_LEN: usize = 4627;

pub fn enforce_strict_hybrid_kem_offer(x25519_pk: &[u8], mlkem_pk: &[u8]) -> Result<(), &'static str> {
    if x25519_pk.len() != REQUIRED_X25519_PK_LEN {
        return Err("ERR_INVALID_CLASSICAL_X25519_LENGTH");
    }
    if mlkem_pk.len() != REQUIRED_MLKEM1024_PK_LEN {
        return Err("ERR_QUANTUM_DOWNGRADE_ATTEMPT_MLKEM1024_MISSING_OR_TRUNCATED");
    }
    if mlkem_pk.iter().all(|&b| b == 0) || x25519_pk.iter().all(|&b| b == 0) {
        return Err("ERR_ZEROIZED_KEY_INJECTION_BLOCKED");
    }
    Ok(())
}

pub fn enforce_strict_hybrid_identity_and_sig(
    ed25519_pk: &[u8],
    mldsa_pk: &[u8],
    ed_sig: &[u8],
    mldsa_sig: &[u8],
) -> Result<(), &'static str> {
    if ed25519_pk.len() != REQUIRED_ED25519_PK_LEN || ed_sig.len() != 64 {
        return Err("ERR_INVALID_ED25519_IDENTITY_OR_SIG");
    }
    if mldsa_pk.len() != REQUIRED_MLDSA87_PK_LEN || mldsa_sig.len() != REQUIRED_MLDSA87_SIG_LEN {
        return Err("ERR_QUANTUM_DOWNGRADE_ATTEMPT_MLDSA87_MISSING_OR_TRUNCATED");
    }
    if mldsa_pk.iter().all(|&b| b == 0) || mldsa_sig.iter().all(|&b| b == 0) {
        return Err("ERR_ZEROIZED_MLDSA87_PAYLOAD_BLOCKED");
    }
    Ok(())
}
