//! FIPS 140-3 Power-On Self-Tests (POST) & Pairwise Consistency Tests (PCT) (Debilidad #2).

use crate::handshake::HybridNodeIdentity;
use pqcrypto_mlkem::mlkem1024::{decapsulate, encapsulate, keypair};
use pqcrypto_traits::kem::SharedSecret;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::digest::{digest, SHA384};
use std::sync::atomic::{AtomicU8, Ordering};

// 0 = No inicializado, 1 = Operacional (POST aprobado), 2 = Bloqueado en Estado de Error
static MODULE_FIPS_STATE: AtomicU8 = AtomicU8::new(0);

/// Ejecuta los auto-tests obligatorios de arranque (FIPS 140-3 POST).
pub fn run_power_on_self_tests() -> Result<(), &'static str> {
    // 1. KAT SHA-384 (NIST FIPS 180-4)
    let h = digest(&SHA384, b"abc");
    let expected_h = [
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69,
        0x9a, 0xc6, 0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
        0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b,
        0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
    ];
    if h.as_ref() != expected_h {
        MODULE_FIPS_STATE.store(2, Ordering::SeqCst);
        return Err("ERR_FIPS_POST_SHA384_KAT_FAILED");
    }

    // 2. KAT AES-256-GCM (NIST SP 800-38D)
    let unbound = UnboundKey::new(&AES_256_GCM, &[0u8; 32]).map_err(|_| {
        MODULE_FIPS_STATE.store(2, Ordering::SeqCst);
        "ERR_FIPS_POST_AES_INIT"
    })?;
    let key = LessSafeKey::new(unbound);
    let mut tag_buf = Vec::new();
    if key
        .seal_in_place_append_tag(Nonce::assume_unique_for_key([0u8; 12]), Aad::empty(), &mut tag_buf)
        .is_err()
    {
        MODULE_FIPS_STATE.store(2, Ordering::SeqCst);
        return Err("ERR_FIPS_POST_AES_SEAL");
    }
    let expected_tag = [
        0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
        0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b,
    ];
    if tag_buf.as_slice() != expected_tag {
        MODULE_FIPS_STATE.store(2, Ordering::SeqCst);
        return Err("ERR_FIPS_POST_AES_KAT_FAILED");
    }

    // 3. Prueba de Consistencia ML-KEM-1024 (NIST FIPS 203)
    let (pk, sk) = keypair();
    let (ss_enc, ct) = encapsulate(&pk);
    let ss_dec = decapsulate(&ct, &sk);
    if ss_enc.as_bytes() != ss_dec.as_bytes() {
        MODULE_FIPS_STATE.store(2, Ordering::SeqCst);
        return Err("ERR_FIPS_POST_MLKEM1024_FAILED");
    }

    // 4. Pairwise Consistency Test (PCT) sobre identidad híbrida Ed25519 + ML-DSA-87
    let id = HybridNodeIdentity::generate();
    run_pairwise_consistency_test(&id)?;

    MODULE_FIPS_STATE.store(1, Ordering::SeqCst);
    Ok(())
}

/// Pairwise Consistency Test (PCT) obligatorio tras generar cualquier par de firmas
pub fn run_pairwise_consistency_test(id: &HybridNodeIdentity) -> Result<(), &'static str> {
    let challenge = b"FIPS140-3-PCT-CHALLENGE-V6.1";
    let sig = id.sign_transcript(challenge);
    if !HybridNodeIdentity::verify_transcript(
        &id.ed25519_pk_bytes,
        &id.mldsa_pk_bytes,
        challenge,
        &sig,
    ) {
        MODULE_FIPS_STATE.store(2, Ordering::SeqCst);
        return Err("ERR_FIPS_PCT_SIGNATURE_INCONSISTENT");
    }
    Ok(())
}

/// Verifica que el módulo haya superado POST antes de permitir operaciones criptográficas
pub fn ensure_fips_operational() -> Result<(), &'static str> {
    match MODULE_FIPS_STATE.load(Ordering::SeqCst) {
        1 => Ok(()),
        2 => Err("ERR_FIPS_MODULE_LOCKED_IN_ERROR_STATE"),
        _ => run_power_on_self_tests(),
    }
}
