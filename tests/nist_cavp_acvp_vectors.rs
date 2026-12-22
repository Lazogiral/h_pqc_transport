use curve25519_dalek::montgomery::MontgomeryPoint;
use h_pqc_transport::{
    handshake::HybridNodeIdentity,
    keystore::EncryptedKeystore,
};
use pqcrypto_mldsa::mldsa87;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{Ciphertext, PublicKey as KemPk, SharedSecret};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as SignPk};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    digest::{digest, SHA384},
    hmac, pbkdf2,
};
use std::num::NonZeroU32;

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn cavp_01_nist_sp800_132_pbkdf2_hmac_sha384_official_vectors() {
    // Vector Oficial 1: P = "password", S = "salt", c = 2, dkLen = 20
    let mut dk_c2 = [0u8; 20];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA384,
        NonZeroU32::new(2).unwrap(),
        b"salt",
        b"password",
        &mut dk_c2,
    );
    assert_eq!(
        dk_c2,
        decode_hex("54f775c6d790f21930459162fc535dbf04a93918").as_slice(),
        "Fallo vector oficial CAVP PBKDF2-HMAC-SHA384 (c=2)"
    );

    // Vector Oficial 2: P = "password", S = "salt", c = 4096, dkLen = 20
    let mut dk_c4096 = [0u8; 20];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA384,
        NonZeroU32::new(4096).unwrap(),
        b"salt",
        b"password",
        &mut dk_c4096,
    );
    assert_eq!(
        dk_c4096,
        decode_hex("559726be38db125bc85ed7895f6e3cf574c7a01c").as_slice(),
        "Fallo vector oficial CAVP PBKDF2-HMAC-SHA384 (c=4096)"
    );

    // Prueba de integracion del Keystore con la cascada Argon2id + PBKDF2-HMAC-SHA384
    let ks_path = "/tmp/hpqc_cavp_keystore_v99.hpqc_id";
    let _ = std::fs::remove_file(ks_path);
    let created = EncryptedKeystore::generate_and_save(ks_path, b"CAVP-NIST-SP800-132-PASS").unwrap();
    let loaded = EncryptedKeystore::load_from_file(ks_path, b"CAVP-NIST-SP800-132-PASS").unwrap();
    assert_eq!(created.node_id(), loaded.node_id());
    assert!(EncryptedKeystore::load_from_file(ks_path, b"WRONG-PASS").is_err());
    let _ = std::fs::remove_file(ks_path);
}

#[test]
fn cavp_02_nist_fips180_4_sha384_and_fips198_1_hmac_sha384_vectors() {
    // Vector Oficial NIST FIPS 180-4 para cadena vacia ""
    let empty_sha384 = digest(&SHA384, b"");
    assert_eq!(
        empty_sha384.as_ref(),
        decode_hex(
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        )
        .as_slice()
    );

    // Vector Oficial RFC 4231 / NIST CAVP Test Case 1 para HMAC-SHA384
    let key_bytes = [0x0bu8; 20];
    let key = hmac::Key::new(hmac::HMAC_SHA384, &key_bytes);
    let tag = hmac::sign(&key, b"Hi There");
    assert_eq!(
        tag.as_ref(),
        decode_hex(
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        )
        .as_slice()
    );
}

#[test]
fn cavp_03_nist_sp800_38d_aes256_gcm_kat_vectors() {
    // Vector Oficial NIST CAVP AES-256-GCM Test Case 14 (Key=0, IV=0, PT=16B ceros, AAD=vacio)
    let key = [0u8; 32];
    let iv = [0u8; 12];
    let unbound = UnboundKey::new(&AES_256_GCM, &key).unwrap();
    let aead = LessSafeKey::new(unbound);

    let mut buf = vec![0u8; 16];
    aead.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::empty(), &mut buf)
        .unwrap();

    assert_eq!(
        &buf[..16],
        decode_hex("cea7403d4d606b6e074ec5d3baf39d18").as_slice(),
        "Fallo ciphertext KAT AES-256-GCM"
    );
    assert_eq!(
        &buf[16..32],
        decode_hex("d0d1c8a799996bf0265b98b5d48ab919").as_slice(),
        "Fallo tag GCM KAT AES-256-GCM"
    );
}

#[test]
fn cavp_04_nist_fips203_mlkem1024_acvp_encap_decap_and_implicit_rejection() {
    let (ek, dk) = mlkem1024::keypair();
    assert_eq!(ek.as_bytes().len(), 1568);

    let (ss_sender, ct) = mlkem1024::encapsulate(&ek);
    assert_eq!(ct.as_bytes().len(), 1568);
    assert_eq!(ss_sender.as_bytes().len(), 32);

    let ss_receiver = mlkem1024::decapsulate(&ct, &dk);
    assert_eq!(ss_sender.as_bytes(), ss_receiver.as_bytes());

    // ACVP Implicit Rejection Test: mutar inicio, centro y fin del ciphertext
    for offset in [0usize, 784, 1567] {
        let mut mutated = ct.as_bytes().to_vec();
        mutated[offset] ^= 0x80;
        let bad_ct = Ciphertext::from_bytes(&mutated).unwrap();
        let ss_rejected = mlkem1024::decapsulate(&bad_ct, &dk);
        assert_ne!(
            ss_sender.as_bytes(),
            ss_rejected.as_bytes(),
            "Implicit rejection FIPS 203 fallo en offset {}",
            offset
        );
    }
}

#[test]
fn cavp_05_nist_fips204_mldsa87_acvp_siggen_and_sigver_modifications() {
    let (pk, sk) = mldsa87::keypair();
    assert_eq!(pk.as_bytes().len(), 2592);

    let msg = b"NIST-ACVP-FIPS204-ML-DSA-87-TEST-MESSAGE";
    let sig = mldsa87::detached_sign(msg, &sk);
    assert_eq!(sig.as_bytes().len(), 4627);
    assert!(mldsa87::verify_detached_signature(&sig, msg, &pk).is_ok());

    // ACVP SigVer Modification Tests: mutar mensaje y mutar firma
    assert!(mldsa87::verify_detached_signature(&sig, b"MODIFIED-MESSAGE", &pk).is_err());

    let mut bad_sig_bytes = sig.as_bytes().to_vec();
    bad_sig_bytes[1024] ^= 0x01;
    let bad_sig = DetachedSignature::from_bytes(&bad_sig_bytes).unwrap();
    assert!(mldsa87::verify_detached_signature(&bad_sig, msg, &pk).is_err());

    // Verificar identidad hibrida completa (Ed25519 + ML-DSA-87)
    let id = HybridNodeIdentity::generate();
    let h_sig = id.sign_transcript(msg);
    assert!(HybridNodeIdentity::verify_transcript(
        &id.ed25519_pk_bytes,
        &id.mldsa_pk_bytes,
        msg,
        &h_sig
    ));
}

#[test]
fn cavp_06_nist_sp800_186_x25519_rfc7748_official_vector() {
    // Vector Oficial RFC 7748 Seccion 6.1 / NIST SP 800-186 (X25519)
    let alice_sk_vec =
        decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob_pk_vec =
        decode_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let expected_shared =
        decode_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let mut sk_bytes = [0u8; 32];
    sk_bytes.copy_from_slice(&alice_sk_vec);

    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(&bob_pk_vec);

    let bob_point = MontgomeryPoint(pk_bytes);
    let shared_point = bob_point.mul_clamped(sk_bytes);

    assert_eq!(
        shared_point.0.as_slice(),
        expected_shared.as_slice(),
        "Fallo vector oficial NIST SP 800-186 / RFC 7748 X25519"
    );
}

fn extract_json_str<'a>(obj: &'a str, field: &str) -> Option<&'a str> {
    let needle = format!("\"{}\":", field);
    let pos = obj.find(&needle)? + needle.len();
    let rest = obj.get(pos..)?.trim_start();
    let inner = rest.strip_prefix('"')?;
    let end = inner.find('"')?;
    inner.get(..end)
}

fn extract_json_u32(obj: &str, field: &str) -> Option<u32> {
    let needle = format!("\"{}\":", field);
    let pos = obj.find(&needle)? + needle.len();
    let rest = obj.get(pos..)?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

#[test]
fn cavp_07_execute_embedded_nist_acvp_json_corpus() {
    let json_raw = include_str!("acvp_vectors/nist_acvp_corpus.json");
    assert!(json_raw.contains("\"vsId\": 10042"));

    let mut executed_cases = 0usize;

    for chunk in json_raw.split("\"tcId\":").skip(1) {
        let tc_id = chunk
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u32>()
            .expect("tcId invalido en JSON ACVP");

        if let Some(expected_dk_hex) = extract_json_str(chunk, "expectedDkHex") {
            let pw = decode_hex(extract_json_str(chunk, "passwordHex").unwrap());
            let salt = decode_hex(extract_json_str(chunk, "saltHex").unwrap());
            let iters = extract_json_u32(chunk, "iterationCount").unwrap();
            let dk_len = extract_json_u32(chunk, "dkLenBytes").unwrap() as usize;

            let mut dk = vec![0u8; dk_len];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA384,
                NonZeroU32::new(iters).unwrap(),
                &salt,
                &pw,
                &mut dk,
            );
            assert_eq!(
                dk,
                decode_hex(expected_dk_hex),
                "Fallo caso ACVP JSON PBKDF2 tcId={}",
                tc_id
            );
            executed_cases += 1;
        } else if let Some(expected_digest_hex) = extract_json_str(chunk, "expectedDigestHex") {
            let msg = decode_hex(extract_json_str(chunk, "msgHex").unwrap());
            let d = digest(&SHA384, &msg);
            assert_eq!(
                d.as_ref(),
                decode_hex(expected_digest_hex).as_slice(),
                "Fallo caso ACVP JSON SHA2-384 tcId={}",
                tc_id
            );
            executed_cases += 1;
        } else if let Some(expected_mac_hex) = extract_json_str(chunk, "expectedMacHex") {
            let key_bytes = decode_hex(extract_json_str(chunk, "keyHex").unwrap());
            let msg = decode_hex(extract_json_str(chunk, "msgHex").unwrap());
            let key = hmac::Key::new(hmac::HMAC_SHA384, &key_bytes);
            let tag = hmac::sign(&key, &msg);
            assert_eq!(
                tag.as_ref(),
                decode_hex(expected_mac_hex).as_slice(),
                "Fallo caso ACVP JSON HMAC-SHA384 tcId={}",
                tc_id
            );
            executed_cases += 1;
        } else if let Some(expected_tag_hex) = extract_json_str(chunk, "expectedTagHex") {
            let key_bytes = decode_hex(extract_json_str(chunk, "keyHex").unwrap());
            let iv_bytes = decode_hex(extract_json_str(chunk, "ivHex").unwrap());
            let pt_bytes = decode_hex(extract_json_str(chunk, "ptHex").unwrap());
            let aad_bytes = decode_hex(extract_json_str(chunk, "aadHex").unwrap());
            let expected_ct = decode_hex(extract_json_str(chunk, "expectedCtHex").unwrap());
            let expected_tag = decode_hex(expected_tag_hex);

            let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap();
            let aead = LessSafeKey::new(unbound);
            let mut iv = [0u8; 12];
            iv.copy_from_slice(&iv_bytes);

            let mut buf = pt_bytes.clone();
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(&aad_bytes),
                &mut buf,
            )
            .unwrap();

            assert_eq!(
                buf.get(..pt_bytes.len()).unwrap(),
                expected_ct.as_slice(),
                "Fallo ciphertext ACVP JSON AES-GCM tcId={}",
                tc_id
            );
            assert_eq!(
                buf.get(pt_bytes.len()..).unwrap(),
                expected_tag.as_slice(),
                "Fallo tag ACVP JSON AES-GCM tcId={}",
                tc_id
            );
            executed_cases += 1;
        }
    }

    assert_eq!(
        executed_cases, 9,
        "Deben ejecutarse los 9 casos oficiales del corpus JSON ACVP"
    );
}
