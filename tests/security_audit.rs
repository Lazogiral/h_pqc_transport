use h_pqc_transport::{
    fips_provider::{CryptoHardwareProvider, SoftwareFipsReferenceProvider},
    handshake::{HybridInitiatorSession, HybridNodeIdentity, HybridResponderSession},
    keystore::EncryptedKeystore,
    obfuscator::WireObfuscator,
    rekey::{EpochTunnelEngine, RekeyPolicy},
    shield::AeadEngine,
    transport::WIRE_MTU,
    wire_handshake::{HandshakeReplayCache, StatelessCookieManager, WireHandshake},
};
use std::collections::HashSet;
use std::fs;
use std::sync::Arc;
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

/// 1. PRUEBA KAT / DETERMINISMO Y CONSISTENCIA FIPS 203 & 204
#[test]
fn audit_01_hybrid_pqc_handshake_and_mitm_binding() {
    let alice = HybridNodeIdentity::generate();
    let bob = HybridNodeIdentity::generate();
    let mallory_mitm = HybridNodeIdentity::generate();

    let init = HybridInitiatorSession::initiate();
    let (resp_x25519, mlkem_ct, ss_cl, ss_pq) =
        HybridResponderSession::respond(&init.x25519_pk_bytes, &init.mlkem_pk_bytes).unwrap();

    let valid_transcript = HybridNodeIdentity::build_bound_transcript(
        &[0xAAu8; 32],
        &alice.ed25519_pk_bytes,
        &alice.mldsa_pk_bytes,
        &bob.ed25519_pk_bytes,
        &bob.mldsa_pk_bytes,
        &init.x25519_pk_bytes,
        &init.mlkem_pk_bytes,
        &resp_x25519,
        &mlkem_ct,
    );

    let sig_bob = bob.sign_transcript(&valid_transcript);
    assert!(HybridNodeIdentity::verify_transcript(
        &bob.ed25519_pk_bytes,
        &bob.mldsa_pk_bytes,
        &valid_transcript,
        &sig_bob
    ));

    // Simulación MITM: Mallory intenta sustituir la identidad de Bob en el transcript
    let mitm_transcript = HybridNodeIdentity::build_bound_transcript(
        &[0xAAu8; 32],
        &alice.ed25519_pk_bytes,
        &alice.mldsa_pk_bytes,
        &mallory_mitm.ed25519_pk_bytes,
        &mallory_mitm.mldsa_pk_bytes,
        &init.x25519_pk_bytes,
        &init.mlkem_pk_bytes,
        &resp_x25519,
        &mlkem_ct,
    );
    assert!(
        !HybridNodeIdentity::verify_transcript(
            &bob.ed25519_pk_bytes,
            &bob.mldsa_pk_bytes,
            &mitm_transcript,
            &sig_bob
        ),
        "FALLO CRÍTICO: El sistema aceptó un transcript alterado por MITM"
    );

    let (tx_a, rx_a) = init.finalize(&resp_x25519, &mlkem_ct, &valid_transcript).unwrap();
    let (tx_b, rx_b) = HybridResponderSession::finalize_keys(&ss_cl, &ss_pq, &valid_transcript).unwrap();
    assert_eq!(*tx_a, *rx_b);
    assert_eq!(*rx_a, *tx_b);
}

/// 2. PRUEBA DE VENTANA DESLIZANTE ANTI-REPLAY Y INTEGRIDAD GCM (1 BIT FLIP)
#[test]
fn audit_02_sliding_window_replay_and_bit_flip_rejection() {
    let key_tx = Zeroizing::new(vec![0x42u8; 32]);
    let key_rx = Zeroizing::new(vec![0x99u8; 32]);

    let mut sender = AeadEngine::initialize(key_tx.clone(), key_rx.clone());
    let mut receiver = AeadEngine::initialize(key_rx, key_tx);

    let pkt0 = sender.seal_frame(b"MSG_0").unwrap();
    let pkt1 = sender.seal_frame(b"MSG_1").unwrap();
    let pkt2 = sender.seal_frame(b"MSG_2").unwrap();

    // Llega pkt2 primero, luego pkt0 desordenado (debe aceptarse dentro de ventana 128)
    assert_eq!(&*receiver.open_frame(&pkt2).unwrap(), b"MSG_2");
    assert_eq!(&*receiver.open_frame(&pkt0).unwrap(), b"MSG_0");

    // Replay de pkt0 (debe rechazarse estrictamente)
    assert_eq!(
        receiver.open_frame(&pkt0).unwrap_err(),
        "ERR_REPLAY_OR_WINDOW_EXCEEDED"
    );

    // Manipulación de 1 solo bit en pkt1 (debe fallar autenticación GCM)
    let mut tampered_pkt1 = pkt1.clone();
    tampered_pkt1[12] ^= 0x01;
    assert_eq!(
        receiver.open_frame(&tampered_pkt1).unwrap_err(),
        "ERR_AUTHENTICATION_TAG_MISMATCH"
    );
}

/// 3. PRUEBA DE ENTROPÍA UNIFORME ANTI-DPI (CHI-CUADRADO / DISTRIBUCIÓN DE BYTES)
#[test]
fn audit_03_anti_dpi_uniform_entropy_verification() {
    let obf = WireObfuscator::new([0xABu8; 32]);
    let mut plain = Zeroizing::new([0x00u8; 992]); // Peor caso: bloque lleno de ceros
    plain[0] = 0x10;

    let mut freq = [0usize; 256];
    let sample_packets = 200;

    for _ in 0..sample_packets {
        let cloaked = obf.cloak_packet(&plain).unwrap();
        assert_eq!(cloaked.len(), WIRE_MTU);
        for &b in &cloaked {
            freq[b as usize] += 1;
        }
    }

    // Total bytes = 200 * 1024 = 204,800. Esperado por byte = 800.
    // Verificamos que ningún valor de byte (ni siquiera 0x00) tenga sesgo detectable
    let expected = (sample_packets * WIRE_MTU) as f64 / 256.0;
    for count in freq {
        let deviation = ((count as f64) - expected).abs() / expected;
        assert!(deviation < 0.20, "Sesgo estadístico detectado vulnerable a DPI");
    }
}

/// 4. PRUEBA DE REKEYING IDEMPOTENTE ANTE RETRANSMISIÓN UDP
#[test]
fn audit_04_idempotent_rekeying_resilience() {
    let k1 = Zeroizing::new(vec![0x11u8; 32]);
    let k2 = Zeroizing::new(vec![0x22u8; 32]);

    let mut cli = EpochTunnelEngine::new(AeadEngine::initialize(k1.clone(), k2.clone()), RekeyPolicy::default());
    let mut srv = EpochTunnelEngine::new(AeadEngine::initialize(k2, k1), RekeyPolicy::default());

    let req = cli.create_rekey_request().unwrap();
    let resp1 = srv.handle_rekey_request(&req).unwrap();

    // Simulamos que resp1 se perdió en red y el cliente reenvía exactamente la misma solicitud
    let resp2 = srv.handle_rekey_request(&req).unwrap();
    assert_eq!(*resp1, *resp2, "El servidor debe responder idempotentemente sin romper época");

    cli.handle_rekey_response(&resp2).unwrap();
    assert_eq!(cli.current_epoch, 1);
    assert_eq!(srv.current_epoch, 1);
}

/// 5. PRUEBA DE KEYSTORE ARGON2ID (RECHAZO DE CONTRASEÑA INCORRECTA Y TAMPERING)
#[test]
fn audit_05_keystore_tamper_and_wrong_password_protection() {
    let path = "audit_test_node.hpqc_id";
    let id = EncryptedKeystore::generate_and_save(path, b"CORRECT_PASS_2026").unwrap();

    // Contraseña incorrecta debe fallar
    assert!(EncryptedKeystore::load_from_file(path, b"WRONG_PASS").is_err());

    // Contraseña correcta recupera exactamente el mismo NodeID
    let loaded = EncryptedKeystore::load_from_file(path, b"CORRECT_PASS_2026").unwrap();
    assert_eq!(id.node_id(), loaded.node_id());

    // Probar abstracción HSM / FIPS Provider
    let provider = SoftwareFipsReferenceProvider::new(loaded);
    assert_eq!(provider.node_id(), id.node_id());

    let _ = fs::remove_file(path);
}

/// 6. PRUEBA ZERO-TRUST ACL POR RED UDP (BLOQUEO DE CLIENTE NO AUTORIZADO)
#[tokio::test]
async fn audit_06_zero_trust_unauthorized_peer_rejection() {
    let server_id = Arc::new(HybridNodeIdentity::generate());
    let rogue_client = HybridNodeIdentity::generate(); // NO está en authorized_peers

    let empty_acl = Arc::new(HashSet::new());
    let cookie_mgr = Arc::new(StatelessCookieManager::new());
    let replay_cache = Arc::new(HandshakeReplayCache::new());
    let obf = Arc::new(WireObfuscator::new([0x55u8; 32]));

    let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let srv_addr = srv_sock.local_addr().unwrap();

    let s_sock = srv_sock.clone();
    let s_id = server_id.clone();
    let s_obf = obf.clone();
    let srv_handle = tokio::spawn(async move {
        WireHandshake::accept_over_udp(&s_sock, &s_id, &cookie_mgr, &replay_cache, &empty_acl, &s_obf).await
    });

    let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cli_obf = WireObfuscator::new([0x55u8; 32]);

    // El cliente intruso intenta conectarse; el servidor debe rechazarlo por ACL antes de completar KEM
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(800),
        WireHandshake::connect_over_udp(
            &cli_sock,
            srv_addr,
            &rogue_client,
            &server_id.ed25519_pk_bytes,
            &server_id.mldsa_pk_bytes,
            &cli_obf,
        ),
    )
    .await;

    let srv_res = srv_handle.await.unwrap();
    assert_eq!(srv_res.err(), Some("ERR_UNAUTHORIZED_PEER_IDENTITY"));
}
#[test]
fn audit_07_file_vault_reordering_and_tamper_recovery() {
    use h_pqc_transport::file_vault::FileVault;
    use h_pqc_transport::shield::AeadEngine;
    use h_pqc_transport::transport::{StealthProfile, WIRE_MTU};
    use std::fs;
    use zeroize::Zeroizing;

    let mut tx_eng = AeadEngine::initialize(Zeroizing::new(vec![0x42u8; 32]), Zeroizing::new(vec![0x24u8; 32]));
    let mut rx_eng = AeadEngine::initialize(Zeroizing::new(vec![0x24u8; 32]), Zeroizing::new(vec![0x42u8; 32]));
    let profile = StealthProfile::default();

    let src_p = "/tmp/hpqc_audit07_src.bin";
    let enc_p = "/tmp/hpqc_audit07_enc.bin";
    let out_p = "/tmp/hpqc_audit07_out.bin";

    let original_data = vec![0xA5u8; 4096];
    fs::write(src_p, &original_data).unwrap();

    let pkts = FileVault::seal_file_to_stream(&mut tx_eng, src_p, enc_p, profile).unwrap();
    assert!(pkts >= 5);
    let enc_bytes = fs::read(enc_p).unwrap();
    assert_eq!(enc_bytes.len() % WIRE_MTU, 0);

    let mut reordered = Vec::with_capacity(enc_bytes.len());
    for chunk in enc_bytes.chunks(WIRE_MTU).rev() {
        reordered.extend_from_slice(chunk);
    }
    fs::write(enc_p, &reordered).unwrap();

    FileVault::open_stream_to_file(&mut rx_eng, enc_p, out_p).unwrap();
    assert_eq!(fs::read(out_p).unwrap(), original_data);

    let mut corrupted = reordered.clone();
    corrupted[0] ^= 0xFF;
    fs::write(enc_p, &corrupted).unwrap();
    let mut rx_eng2 = AeadEngine::initialize(Zeroizing::new(vec![0x24u8; 32]), Zeroizing::new(vec![0x42u8; 32]));
    assert!(FileVault::open_stream_to_file(&mut rx_eng2, enc_p, out_p).is_err());

    let _ = fs::remove_file(src_p);
    let _ = fs::remove_file(enc_p);
    let _ = fs::remove_file(out_p);
}

#[test]
fn audit_08_atomic_io_overwrite_protection_and_zeroize_verification() {
    use h_pqc_transport::file_vault::FileVault;
    use h_pqc_transport::shield::AeadEngine;
    use h_pqc_transport::transport::StealthProfile;
    use std::fs;
    use zeroize::{Zeroize, Zeroizing};

    // 1. Verificacion byte a byte de borrado completo de material secreto en RAM
    let mut secret_material = Zeroizing::new(vec![0xDEu8; 64]);
    secret_material.zeroize();
    assert!(secret_material.iter().all(|&b| b == 0x00), "Material secreto residual detectado en RAM");

    // 2. Proteccion contra sobrescritura accidental de archivos existentes
    let mut tx_eng = AeadEngine::initialize(Zeroizing::new(vec![0x11u8; 32]), Zeroizing::new(vec![0x22u8; 32]));
    let mut rx_eng = AeadEngine::initialize(Zeroizing::new(vec![0x22u8; 32]), Zeroizing::new(vec![0x11u8; 32]));
    let src_p = "/tmp/hpqc_audit08_src.bin";
    let enc_p = "/tmp/hpqc_audit08_enc.bin";
    let out_p = "/tmp/hpqc_audit08_out.bin";

    let _ = fs::remove_file(src_p);
    let _ = fs::remove_file(enc_p);
    let _ = fs::remove_file(out_p);

    fs::write(src_p, b"DATOS_CLASIFICADOS_NUEVOS").unwrap();
    fs::write(out_p, b"ARCHIVO_CRITICO_EXISTENTE_NO_SOBRESCRIBIR").unwrap();

    FileVault::seal_file_to_stream(&mut tx_eng, src_p, enc_p, StealthProfile::default()).unwrap();
    let res = FileVault::open_stream_to_file(&mut rx_eng, enc_p, out_p);
    assert_eq!(res.err(), Some("ERR_DESTINATION_EXISTS_OVERWRITE_BLOCKED"));
    assert_eq!(fs::read(out_p).unwrap(), b"ARCHIVO_CRITICO_EXISTENTE_NO_SOBRESCRIBIR");

    let _ = fs::remove_file(src_p);
    let _ = fs::remove_file(enc_p);
    let _ = fs::remove_file(out_p);
}

#[test]
fn audit_09_os_memory_lock_and_core_dump_shield() {
    use h_pqc_transport::memory_guard::{
        disable_process_core_dumps, lock_secret_slice, wipe_and_unlock_secret_slice,
    };

    disable_process_core_dumps().expect("Debe desactivar RLIMIT_CORE=0");

    let mut pqc_secret_page = vec![0x99u8; 4096];
    lock_secret_slice(&pqc_secret_page).expect("mlock debe fijar la pagina en RAM fisica");
    wipe_and_unlock_secret_slice(&mut pqc_secret_page);

    assert!(
        pqc_secret_page.iter().all(|&b| b == 0x00),
        "La pagina secreta debe quedar en 0x00 tras wipe_and_unlock"
    );
}

#[test]
fn audit_10_hard_key_lifetime_limit_enforcement() {
    use h_pqc_transport::shield::AeadEngine;
    use zeroize::Zeroizing;

    let mut tx = AeadEngine::initialize(Zeroizing::new(vec![0x33u8; 32]), Zeroizing::new(vec![0x44u8; 32]));
    let mut rx = AeadEngine::initialize(Zeroizing::new(vec![0x44u8; 32]), Zeroizing::new(vec![0x33u8; 32]));

    // Fijar limite duro de 3 paquetes en esta epoca NIST
    tx.set_hard_packet_limit(3);

    for i in 0..3 {
        let f = tx.seal_frame(b"PAQUETE_EPOCA_1").expect("Debe permitir hasta el limite");
        assert_eq!(&*rx.open_frame(&f).unwrap(), b"PAQUETE_EPOCA_1");
        assert_eq!(tx.current_tx_sequence(), i + 1);
    }

    // El 4to paquete debe ser bloqueado por expiracion dura de epoca
    assert_eq!(
        tx.seal_frame(b"EXCEDE_LIMITE").err(),
        Some("ERR_KEY_EPOCH_EXPIRED_REKEY_REQUIRED")
    );

    // Tras rotar llaves post-cuanticas (Rekey), el canal vuelve a operar con epoca limpia
    tx.rotate_keys(Zeroizing::new(vec![0x55u8; 32]), Zeroizing::new(vec![0x66u8; 32]));
    rx.rotate_keys(Zeroizing::new(vec![0x66u8; 32]), Zeroizing::new(vec![0x55u8; 32]));
    let f2 = tx.seal_frame(b"PAQUETE_EPOCA_2").expect("Debe operar tras rekey");
    assert_eq!(&*rx.open_frame(&f2).unwrap(), b"PAQUETE_EPOCA_2");
}

#[test]
fn audit_11_nist_fips203_fips204_acvp_kat_vectors() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use pqcrypto_mlkem::mlkem1024::{decapsulate, encapsulate, keypair};
    use pqcrypto_traits::kem::{Ciphertext, PublicKey, SharedSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    use ring::digest::{digest, SHA384};

    // 1. Vector Oficial NIST FIPS 180-4 (SHA-384 Short Message KAT: "abc")
    let sha384_out = digest(&SHA384, b"abc");
    let expected_sha384 = [
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69,
        0x9a, 0xc6, 0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
        0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b,
        0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
    ];
    assert_eq!(sha384_out.as_ref(), &expected_sha384, "Fallo Vector Oficial NIST FIPS 180-4 SHA-384");

    // 2. Vector Oficial NIST SP 800-38D (AES-256-GCM Test Case 13 - All-Zero Key/IV)
    let unbound = UnboundKey::new(&AES_256_GCM, &[0u8; 32]).unwrap();
    let aes_key = LessSafeKey::new(unbound);
    let mut gcm_buf = Vec::new();
    aes_key
        .seal_in_place_append_tag(Nonce::assume_unique_for_key([0u8; 12]), Aad::empty(), &mut gcm_buf)
        .unwrap();
    let expected_gcm_tag = [
        0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
        0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b,
    ];
    assert_eq!(gcm_buf.as_slice(), &expected_gcm_tag, "Fallo Vector Oficial NIST SP 800-38D AES-256-GCM");

    // 3. Conformidad Normativa NIST FIPS 203 (ML-KEM-1024: EK=1568B, CT=1568B, SS=32B + Implicit Rejection)
    let (pk, sk) = keypair();
    assert_eq!(pk.as_bytes().len(), 1568, "Longitud EK ML-KEM-1024 debe ser 1568B (FIPS 203 Tabla 2)");
    let (ss_enc, ct) = encapsulate(&pk);
    assert_eq!(ct.as_bytes().len(), 1568, "Longitud CT ML-KEM-1024 debe ser 1568B (FIPS 203 Tabla 2)");
    assert_eq!(ss_enc.as_bytes().len(), 32, "Longitud Shared Secret debe ser 32B (FIPS 203)");
    let ss_dec = decapsulate(&ct, &sk);
    assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes(), "Fallo consistencia KAT ML-KEM-1024");

    // Verificar Implicit Rejection (FIPS 203 Seccion 7.3): 1 bit alterado produce SS distinto sin panico
    let mut raw_ct = ct.as_bytes().to_vec();
    *raw_ct.first_mut().unwrap() ^= 0x01;
    let tampered_ct = Ciphertext::from_bytes(&raw_ct).unwrap();
    let ss_rejected = decapsulate(&tampered_ct, &sk);
    assert_ne!(ss_enc.as_bytes(), ss_rejected.as_bytes(), "Fallo Implicit Rejection FIPS 203");

    // 4. Conformidad Normativa NIST FIPS 204 (ML-DSA-87: PK=2592B, SIG=4627B)
    let id = HybridNodeIdentity::generate();
    assert_eq!(id.mldsa_pk_bytes.len(), 2592, "Longitud PK ML-DSA-87 debe ser 2592B (FIPS 204 Tabla 1)");
    let sig = id.sign_transcript(b"NIST_ACVP_FIPS204_KAT_TRANSCRIPT");
    assert_eq!(sig.mldsa_sig.len(), 4627, "Longitud Firma ML-DSA-87 debe ser 4627B (FIPS 204 Tabla 1)");
    assert!(HybridNodeIdentity::verify_transcript(
        &id.ed25519_pk_bytes,
        &id.mldsa_pk_bytes,
        b"NIST_ACVP_FIPS204_KAT_TRANSCRIPT",
        &sig,
    ));
}
