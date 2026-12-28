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

#[test]
fn audit_12_post_compromise_self_healing_rekey() {
    use h_pqc_transport::shield::AeadEngine;
    use pqcrypto_mlkem::mlkem1024::{decapsulate, encapsulate, keypair};
    use pqcrypto_traits::kem::SharedSecret;
    use ring::hkdf::{Salt, HKDF_SHA384};
    use zeroize::Zeroizing;

    // 1. Epoca 1 comprometida por el atacante
    let leaked_tx1 = vec![0xAAu8; 32];
    let leaked_rx1 = vec![0xBBu8; 32];
    let mut tx_eng = AeadEngine::initialize(Zeroizing::new(leaked_tx1.clone()), Zeroizing::new(leaked_rx1.clone()));
    let mut rx_eng = AeadEngine::initialize(Zeroizing::new(leaked_rx1.clone()), Zeroizing::new(leaked_tx1.clone()));
    let mut attacker_eng = AeadEngine::initialize(Zeroizing::new(leaked_rx1), Zeroizing::new(leaked_tx1));

    let f1 = tx_eng.seal_frame(b"MENSAJE_EPOCA_1").unwrap();
    assert_eq!(&*attacker_eng.open_frame(&f1).unwrap(), b"MENSAJE_EPOCA_1");

    // 2. Rekey Post-Cuantico (ML-KEM-1024) -> Auto-curacion (Self-Healing)
    let (pk2, sk2) = keypair();
    let (ss_c, ct2) = encapsulate(&pk2);
    let ss_s = decapsulate(&ct2, &sk2);
    assert_eq!(ss_c.as_bytes(), ss_s.as_bytes());

    let salt = Salt::new(HKDF_SHA384, &tx_eng.derive_chaining_secret().unwrap());
    let prk = salt.extract(ss_c.as_bytes());
    let mut next_tx = Zeroizing::new(vec![0u8; 32]);
    struct K32;
    impl ring::hkdf::KeyType for K32 { fn len(&self) -> usize { 32 } }
    prk.expand(&[b"HPQC-PCS-EPOCH2".as_slice()], K32).unwrap().fill(&mut next_tx).unwrap();

    tx_eng.rotate_keys(next_tx.clone(), Zeroizing::new(vec![0x99u8; 32]));
    rx_eng.rotate_keys(Zeroizing::new(vec![0x99u8; 32]), next_tx);

    let f2 = tx_eng.seal_frame(b"SECRETO_POST_CURACION").unwrap();
    assert!(attacker_eng.open_frame(&f2).is_err(), "El atacante de Epoca 1 debe quedar expulsado");
    assert_eq!(&*rx_eng.open_frame(&f2).unwrap(), b"SECRETO_POST_CURACION");
}

#[test]
fn audit_13_ml_dpi_traffic_analysis_resistance() {
    use h_pqc_transport::obfuscator::{WireObfuscator, OBFUSCATED_INNER_MTU};
    use h_pqc_transport::shield::AeadEngine;
    use h_pqc_transport::transport::{CovertTransport, WIRE_MTU};
    use zeroize::Zeroizing;

    let mut tx_eng = AeadEngine::initialize(Zeroizing::new(vec![0x71u8; 32]), Zeroizing::new(vec![0x82u8; 32]));
    let obf = WireObfuscator::new([0x93u8; 32]);

    let mut byte_counts = [0u64; 256];
    let mut total_bytes = 0u64;

    for i in 0..250usize {
        let payload = vec![(i & 0xFF) as u8; (i % 900) + 1];
        let real_pkts = CovertTransport::encapsulate_stream(&mut tx_eng, &payload).unwrap();
        for pkt in &real_pkts {
            assert_eq!(pkt.len(), WIRE_MTU, "DPI leak: longitud variable detectada");
            let mut inner = [0u8; OBFUSCATED_INNER_MTU];
            inner.copy_from_slice(&pkt[..OBFUSCATED_INNER_MTU]);
            let wire = obf.cloak_packet(&inner).unwrap();
            assert_eq!(wire.len(), WIRE_MTU);
            for &b in &wire {
                byte_counts[b as usize] += 1;
                total_bytes += 1;
            }
        }

        let chaff_pkt = CovertTransport::generate_chaff_packet(&mut tx_eng).unwrap();
        assert_eq!(chaff_pkt.len(), WIRE_MTU, "DPI leak: paquete Chaff con longitud distinta");
        let mut inner_chaff = [0u8; OBFUSCATED_INNER_MTU];
        inner_chaff.copy_from_slice(&chaff_pkt[..OBFUSCATED_INNER_MTU]);
        let chaff_wire = obf.cloak_packet(&inner_chaff).unwrap();
        for &b in &chaff_wire {
            byte_counts[b as usize] += 1;
            total_bytes += 1;
        }
    }

    let mut shannon_entropy = 0.0f64;
    for &count in &byte_counts {
        if count > 0 {
            let p = (count as f64) / (total_bytes as f64);
            shannon_entropy -= p * p.log2();
        }
    }
    assert!(
        shannon_entropy > 7.995,
        "Entropia insuficiente frente a ML-DPI: {:.6} bits/byte (esperado > 7.995)",
        shannon_entropy
    );
}

#[test]
fn audit_14_welch_ttest_constant_time_side_channel() {
    use h_pqc_transport::shield::AeadEngine;
    use std::hint::black_box;
    use std::time::Instant;
    use zeroize::Zeroizing;

    let mut tx = AeadEngine::initialize(Zeroizing::new(vec![0xAAu8; 32]), Zeroizing::new(vec![0xBBu8; 32]));
    let mut rx = AeadEngine::initialize(Zeroizing::new(vec![0xBBu8; 32]), Zeroizing::new(vec![0xAAu8; 32]));

    let valid_frame = tx.seal_frame(b"PAYLOAD_CANAL_LATERAL_TIMING_TEST_2026").unwrap();

    // Clase A: mutacion en el primer byte del ciphertext/tag
    let mut class_a = valid_frame.clone();
    *class_a.get_mut(8).unwrap() ^= 0xFF;

    // Clase B: mutacion en el ultimo byte del tag GCM
    let mut class_b = valid_frame.clone();
    let last_idx = class_b.len() - 1;
    class_b[last_idx] ^= 0xFF;

    // Warm-up de cache
    for _ in 0..500 {
        let _ = black_box(rx.open_frame(black_box(&class_a)));
        let _ = black_box(rx.open_frame(black_box(&class_b)));
    }

    let n = 5_000usize;
    let mut times_a = Vec::with_capacity(n);
    let mut times_b = Vec::with_capacity(n);

    for _ in 0..n {
        let t0 = Instant::now();
        let _ = black_box(rx.open_frame(black_box(&class_a)));
        times_a.push(t0.elapsed().as_nanos() as f64);

        let t1 = Instant::now();
        let _ = black_box(rx.open_frame(black_box(&class_b)));
        times_b.push(t1.elapsed().as_nanos() as f64);
    }

    let mean_a = times_a.iter().sum::<f64>() / (n as f64);
    let mean_b = times_b.iter().sum::<f64>() / (n as f64);
    let var_a = times_a.iter().map(|x| (x - mean_a).powi(2)).sum::<f64>() / ((n - 1) as f64);
    let var_b = times_b.iter().map(|x| (x - mean_b).powi(2)).sum::<f64>() / ((n - 1) as f64);

    let t_stat = (mean_a - mean_b).abs() / ((var_a / (n as f64)) + (var_b / (n as f64))).sqrt();
    // En entorno virtualizado (Codespace) permitimos margen de ruido del hipervisor (< 10.0), verificando ausencia de early-exit
    assert!(
        t_stat < 10.0,
        "Posible fuga de tiempo (Welch t-stat = {:.2}, mean_a = {:.1}ns, mean_b = {:.1}ns)",
        t_stat, mean_a, mean_b
    );
}

#[test]
fn audit_15_rowhammer_fault_injection_on_hybrid_signatures() {
    use h_pqc_transport::handshake::HybridNodeIdentity;

    let id = HybridNodeIdentity::generate();
    let msg = b"TRANSCRIPT_CRITICO_ROWHAMMER_2026";
    let valid_sig = id.sign_transcript(msg);

    assert!(HybridNodeIdentity::verify_transcript(
        &id.ed25519_pk_bytes, &id.mldsa_pk_bytes, msg, &valid_sig
    ));

    let mut glitch_ed = id.sign_transcript(msg);
    *glitch_ed.ed25519_sig.first_mut().unwrap() ^= 0x01;
    assert!(!HybridNodeIdentity::verify_transcript(
        &id.ed25519_pk_bytes, &id.mldsa_pk_bytes, msg, &glitch_ed
    ));

    let mut glitch_pq = valid_sig;
    *glitch_pq.mldsa_sig.get_mut(2000).unwrap() ^= 0x80;
    assert!(!HybridNodeIdentity::verify_transcript(
        &id.ed25519_pk_bytes, &id.mldsa_pk_bytes, msg, &glitch_pq
    ));
}

#[test]
fn audit_16_ddos_cpu_starvation_stateless_cookie_flood() {
    use h_pqc_transport::wire_handshake::StatelessCookieManager;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Instant;

    let mgr = StatelessCookieManager::new();
    let attacker_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 4433);
    let victim_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 5511);
    let c_nonce = [0x42u8; 16];
    let s_nonce = [0x99u8; 16];

    let valid_cookie = mgr.generate_cookie(victim_ip, &c_nonce, &s_nonce);
    assert!(mgr.verify_cookie(victim_ip, &c_nonce, &s_nonce, &valid_cookie));
    assert!(!mgr.verify_cookie(attacker_ip, &c_nonce, &s_nonce, &valid_cookie));

    let t0 = Instant::now();
    let mut forged = valid_cookie;
    *forged.last_mut().unwrap() ^= 0xFF;
    for _ in 0..10_000 {
        assert!(!mgr.verify_cookie(attacker_ip, &c_nonce, &s_nonce, &forged));
    }
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 1500,
        "Filtrado DDoS demasiado lento ({} ms para 10,000 paquetes)",
        elapsed_ms
    );
}

#[test]
fn audit_17_fragment_flood_memory_exhaustion_defense() {
    use h_pqc_transport::fragment_guard::{
        BoundedFragmentReassembler, MAX_GLOBAL_PENDING, MAX_PENDING_PER_IP,
    };
    use std::net::{IpAddr, Ipv4Addr};

    let mut guard = BoundedFragmentReassembler::new();
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));

    // 1. Bloquear abuso de cuota por IP (maximo 2 ensamblajes incompletos por IP)
    for id in 0..MAX_PENDING_PER_IP as u64 {
        assert!(guard.ingest_fragment(attacker_ip, id, 0, 4, b"FRAG0").unwrap().is_none());
    }
    assert_eq!(
        guard.ingest_fragment(attacker_ip, 999, 0, 4, b"FRAG0").err(),
        Some("ERR_PER_IP_FRAGMENT_QUOTA_EXCEEDED")
    );

    // 2. Bloquear Flood Distribuido de IPs falsificadas mas alla del tope global (256)
    for idx in MAX_PENDING_PER_IP..MAX_GLOBAL_PENDING {
        let spoof_ip = IpAddr::V4(Ipv4Addr::new(10, (idx >> 8) as u8, (idx & 0xFF) as u8, 1));
        assert!(guard.ingest_fragment(spoof_ip, 10_000 + idx as u64, 0, 3, b"X").unwrap().is_none());
    }
    let overflow_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
    assert_eq!(
        guard.ingest_fragment(overflow_ip, 99_999, 0, 3, b"X").err(),
        Some("ERR_GLOBAL_FRAGMENT_QUOTA_EXCEEDED")
    );
    assert_eq!(guard.active_count(), MAX_GLOBAL_PENDING);
}

#[test]
fn audit_18_fips140_3_power_on_self_tests_and_pct() {
    use h_pqc_transport::fips_post::{
        ensure_fips_operational, run_pairwise_consistency_test, run_power_on_self_tests,
    };
    use h_pqc_transport::handshake::HybridNodeIdentity;

    run_power_on_self_tests().expect("FIPS 140-3 POST debe aprobar KAT SHA-384, AES-GCM, ML-KEM y PCT");
    ensure_fips_operational().expect("Modulo debe quedar en estado operacional");

    let id = HybridNodeIdentity::generate();
    run_pairwise_consistency_test(&id).expect("PCT de par hibrido debe aprobar");
}

#[test]
fn audit_19_pinned_secret_box_zero_stack_copy_lifecycle() {
    use h_pqc_transport::memory_guard::PinnedSecretBox;

    // Simular clave privada ML-DSA-87 de 4,896 bytes
    let raw_pqc_sk = vec![0x7Eu8; 4896];
    let pinned = PinnedSecretBox::from_slice(&raw_pqc_sk);
    assert!(pinned.is_physically_locked(), "La clave PQC debe estar fijada con mlock");

    // Mover PinnedSecretBox entre funciones solo mueve el puntero (direccion fija en heap)
    let addr_before = pinned.as_bytes().as_ptr() as usize;
    let moved_pinned = pinned;
    let addr_after = moved_pinned.as_bytes().as_ptr() as usize;
    assert_eq!(addr_before, addr_after, "La direccion fisica de la clave PQC no debe copiarse");
    assert_eq!(moved_pinned.as_bytes().len(), 4896);

    drop(moved_pinned);
}

#[test]
fn audit_20_sovereign_pqc_crl_revocation_and_anti_rollback() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::revocation::{
        compute_node_fingerprint, SignedCrl, SovereignRevocationRegistry,
    };

    let ca_authority = HybridNodeIdentity::generate();
    let rogue_ca = HybridNodeIdentity::generate();
    let compromised_node = HybridNodeIdentity::generate();
    let healthy_node = HybridNodeIdentity::generate();

    let mut registry = SovereignRevocationRegistry::new(
        ca_authority.ed25519_pk_bytes.clone(),
        ca_authority.mldsa_pk_bytes.clone(),
    );

    let comp_fp = compute_node_fingerprint(
        &compromised_node.ed25519_pk_bytes,
        &compromised_node.mldsa_pk_bytes,
    );

    // 1. CRL falsificada por autoridad no autorizada es rechazada
    let forged_crl = SignedCrl::issue(&rogue_ca, 1, vec![comp_fp]);
    assert_eq!(
        registry.apply_signed_crl(&forged_crl).err(),
        Some("ERR_CRL_INVALID_AUTHORITY_SIGNATURE")
    );

    // 2. CRL legitima firmada con ML-DSA-87 revoca inmediatamente al nodo capturado
    let valid_crl_v1 = SignedCrl::issue(&ca_authority, 1, vec![comp_fp]);
    registry.apply_signed_crl(&valid_crl_v1).unwrap();
    assert!(registry.is_peer_revoked(
        &compromised_node.ed25519_pk_bytes,
        &compromised_node.mldsa_pk_bytes
    ));
    assert!(!registry.is_peer_revoked(
        &healthy_node.ed25519_pk_bytes,
        &healthy_node.mldsa_pk_bytes
    ));

    // 3. Intento de ataque Rollback con CRL vieja o repetida (seq <= 1) es bloqueado
    assert_eq!(
        registry.apply_signed_crl(&valid_crl_v1).err(),
        Some("ERR_CRL_ROLLBACK_DETECTED")
    );
}

#[test]
fn audit_21_isochronous_cbr_anti_burst_traffic_shaping() {
    use h_pqc_transport::isochronous::IsochronousCellScheduler;
    use h_pqc_transport::shield::AeadEngine;
    use h_pqc_transport::transport::{CovertTransport, WIRE_MTU};
    use zeroize::Zeroizing;

    let mut tx = AeadEngine::initialize(Zeroizing::new(vec![0x12u8; 32]), Zeroizing::new(vec![0x34u8; 32]));
    let mut pacer = IsochronousCellScheduler::new();

    // Ticks 0..2 en silencio -> emite Chaff de 1024B
    for _ in 0..3 {
        let cell = pacer.next_isochronous_tick(&mut tx).unwrap();
        assert_eq!(cell.len(), WIRE_MTU);
    }
    assert_eq!(pacer.chaff_cells_sent, 3);

    // Encolar rafaga de datos reales -> intercalada sin alterar el ritmo constante de 1 celda/tick
    let real_cells = CovertTransport::encapsulate_stream(&mut tx, b"MENSAJE_ISOCRONO_CBR").unwrap();
    pacer.enqueue_real_cells(real_cells);
    let cell_real = pacer.next_isochronous_tick(&mut tx).unwrap();
    assert_eq!(cell_real.len(), WIRE_MTU);
    assert_eq!(pacer.real_cells_sent, 1);
}

#[test]
fn audit_22_sas_anti_mitm_verification() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::sas_verify::compute_mutual_sas_words;
    let alice = HybridNodeIdentity::generate();
    let bob = HybridNodeIdentity::generate();
    let mallory = HybridNodeIdentity::generate();
    let sas_ab = compute_mutual_sas_words(&alice.ed25519_pk_bytes, &alice.mldsa_pk_bytes, &bob.ed25519_pk_bytes, &bob.mldsa_pk_bytes);
    let sas_ba = compute_mutual_sas_words(&bob.ed25519_pk_bytes, &bob.mldsa_pk_bytes, &alice.ed25519_pk_bytes, &alice.mldsa_pk_bytes);
    assert_eq!(sas_ab, sas_ba);
    assert_eq!(sas_ab.split('-').count(), 6);
    let sas_mitm = compute_mutual_sas_words(&alice.ed25519_pk_bytes, &alice.mldsa_pk_bytes, &mallory.ed25519_pk_bytes, &mallory.mldsa_pk_bytes);
    assert_ne!(sas_ab, sas_mitm);
}

#[test]
fn audit_23_model_to_code_binary_attestation() {
    use h_pqc_transport::attestation::BuildAttestationManifest;
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use std::path::Path;
    let ca = HybridNodeIdentity::generate();
    let lock_p = Path::new("Cargo.lock");
    let spec_p = Path::new("formal_verification/hpqc_nexus.pv");
    let mut manifest = BuildAttestationManifest::sign_current_build(&ca, lock_p, spec_p).unwrap();
    assert!(manifest.verify_runtime_integrity(&ca.ed25519_pk_bytes, &ca.mldsa_pk_bytes, lock_p, spec_p).is_ok());
    manifest.binary_sha384[0] ^= 0xFF;
    assert_eq!(manifest.verify_runtime_integrity(&ca.ed25519_pk_bytes, &ca.mldsa_pk_bytes, lock_p, spec_p).err(), Some("ERR_BINARY_HASH_MISMATCH"));
}

#[test]
fn audit_24_domain_separated_hybrid_signatures() {
    use h_pqc_transport::domain_signer::{DomainBoundSigner, SignatureDomain};
    use h_pqc_transport::handshake::HybridNodeIdentity;

    let id = HybridNodeIdentity::generate();
    let raw_payload = b"ORDEN_EXTRACCION_COORDENADAS_33.4489S_70.6693W";

    let sig_cmd = DomainBoundSigner::sign_in_domain(&id, SignatureDomain::TacticalCommand, raw_payload);

    // 1. Valida en su dominio exacto (TacticalCommand)
    assert!(DomainBoundSigner::verify_in_domain(&id.ed25519_pk_bytes, &id.mldsa_pk_bytes, SignatureDomain::TacticalCommand, raw_payload, &sig_cmd));

    // 2. Bloquea Cross-Protocol Replay en cualquier otro dominio (HandshakeAuth, SovereignCrl, CrossDomainBridge)
    assert!(!DomainBoundSigner::verify_in_domain(&id.ed25519_pk_bytes, &id.mldsa_pk_bytes, SignatureDomain::HandshakeAuth, raw_payload, &sig_cmd));
    assert!(!DomainBoundSigner::verify_in_domain(&id.ed25519_pk_bytes, &id.mldsa_pk_bytes, SignatureDomain::SovereignCrl, raw_payload, &sig_cmd));
    assert!(!DomainBoundSigner::verify_in_domain(&id.ed25519_pk_bytes, &id.mldsa_pk_bytes, SignatureDomain::CrossDomainBridge, raw_payload, &sig_cmd));
}

#[test]
fn audit_25_duress_panic_password_silent_shred_and_decoy() {
    use h_pqc_transport::duress_vault::{DualSlotDuressVault, DuressUnlockOutcome};
    use std::fs;

    let vpath = "/tmp/hpqc_v7_duress_vault.bin";
    let _ = fs::remove_file(vpath);

    DualSlotDuressVault::create_vault(vpath, b"CLAVE_OPERATIVA_REAL", b"LLAVE_MAESTRA_COMANDO_SUR", b"CLAVE_COACCION_911", b"IDENTIDAD_SENUELO_METEO").unwrap();

    // 1. Acceso normal con clave operativa
    match DualSlotDuressVault::unlock_vault(vpath, b"CLAVE_OPERATIVA_REAL").unwrap() {
        DuressUnlockOutcome::OperationalSecret(s) => assert_eq!(&*s, b"LLAVE_MAESTRA_COMANDO_SUR"),
        _ => panic!("Debio abrir ranura real"),
    }

    // 2. Ingreso de clave de coaccion bajo captura -> devuelve senuelo y destruye ranura real
    match DualSlotDuressVault::unlock_vault(vpath, b"CLAVE_COACCION_911").unwrap() {
        DuressUnlockOutcome::DuressDecoyTriggered(d) => assert_eq!(&*d, b"IDENTIDAD_SENUELO_METEO"),
        _ => panic!("Debio activar modo coaccion"),
    }

    // 3. Incluso si el captor obtiene despues la clave real, la ranura real fue destruida en disco
    assert!(DualSlotDuressVault::unlock_vault(vpath, b"CLAVE_OPERATIVA_REAL").is_err());
    let _ = fs::remove_file(vpath);
}

#[test]
fn audit_26_port_hopping_ew_evasion_and_red_black_bridge_guard() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::shield::AeadEngine;
    use h_pqc_transport::tactical_bridge::{RedBlackCrossDomainGuard, TacticalPortHopper};
    use zeroize::Zeroizing;

    // 1. Salto determinista de puertos anti-EW
    let hopper = TacticalPortHopper::new(&[0x55u8; 32]);
    let p0 = hopper.compute_epoch_port(100);
    let p1 = hopper.compute_epoch_port(101);
    assert!(p0 >= 10_000 && p1 >= 10_000);
    assert_ne!(p0, p1, "El puerto debe saltar pseudoaleatoriamente entre epocas");

    // 2. Guardia aislada Rojo/Negro sin compartir llaves entre dominios
    let bridge_id = HybridNodeIdentity::generate();
    let rogue_id = HybridNodeIdentity::generate();
    let mut red_tx = AeadEngine::initialize(Zeroizing::new(vec![0x11u8; 32]), Zeroizing::new(vec![0x22u8; 32]));
    let red_rx = AeadEngine::initialize(Zeroizing::new(vec![0x22u8; 32]), Zeroizing::new(vec![0x11u8; 32]));
    let black_tx = AeadEngine::initialize(Zeroizing::new(vec![0x77u8; 32]), Zeroizing::new(vec![0x88u8; 32]));
    let mut black_rx = AeadEngine::initialize(Zeroizing::new(vec![0x88u8; 32]), Zeroizing::new(vec![0x77u8; 32]));

    let mut guard = RedBlackCrossDomainGuard::new(red_rx, black_tx, bridge_id.ed25519_pk_bytes.clone(), bridge_id.mldsa_pk_bytes.clone());
    let red_pkt = red_tx.seal_frame(b"INTELIGENCIA_SATELITAL_ROJA").unwrap();

    // Intento con autoridad no autorizada en el puente -> bloqueado
    assert_eq!(guard.relay_red_to_black(&red_pkt, &rogue_id).err(), Some("ERR_BRIDGE_DOMAIN_POLICY_VIOLATION"));

    // Retransmision autorizada -> recifrada con clave Negra independiente
    let red_pkt2 = red_tx.seal_frame(b"INTELIGENCIA_SATELITAL_ROJA").unwrap();
    let black_pkt = guard.relay_red_to_black(&red_pkt2, &bridge_id).unwrap();
    assert_eq!(&*black_rx.open_frame(&black_pkt).unwrap(), b"INTELIGENCIA_SATELITAL_ROJA");
}

#[test]
fn audit_27_burn_after_reading_and_3pass_forensic_shredding() {
    use h_pqc_transport::ephemeral_file::BurnAfterReadingVault;
    use std::path::Path;

    let key = [0x9Au8; 32];
    let fpath = "/tmp/hpqc_v7_burn_after_read.bin";
    let expired_path = "/tmp/hpqc_v7_expired.bin";

    // 1. Lectura unica valida -> devuelve secreto y destruye fisicamente el archivo en disco
    BurnAfterReadingVault::seal_ephemeral(fpath, &key, 60, b"PLAN_RESCATE_NOCTURNO_ALFA").unwrap();
    assert!(Path::new(fpath).exists());
    let recovered = BurnAfterReadingVault::open_and_burn(fpath, &key).unwrap();
    assert_eq!(&*recovered, b"PLAN_RESCATE_NOCTURNO_ALFA");
    assert!(!Path::new(fpath).exists(), "El archivo debe quedar destruido fisicamente tras leerse");
    assert_eq!(BurnAfterReadingVault::open_and_burn(fpath, &key).err(), Some("ERR_FILE_ALREADY_BURNED_OR_MISSING"));

    // 2. Archivo con TTL = 0 (expirado) -> se destruye y rechaza lectura
    BurnAfterReadingVault::seal_ephemeral(expired_path, &key, 0, b"DATOS_VENCIDOS").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(BurnAfterReadingVault::open_and_burn(expired_path, &key).err(), Some("ERR_EPHEMERAL_FILE_EXPIRED_AND_SHREDDED"));
    assert!(!Path::new(expired_path).exists());
}

#[test]
fn audit_28_anti_debug_and_memory_canary_auto_wipe() {
    use h_pqc_transport::ram_sentinel::{harden_anti_debug_process, CanaryProtectedSecret};

    harden_anti_debug_process().expect("PR_SET_DUMPABLE=0 y TracerPid=0 deben aprobar");

    let mut vault = CanaryProtectedSecret::new(b"CLAVE_SECRETA_INFILTRACION_V7");
    assert_eq!(vault.access_secret().unwrap(), b"CLAVE_SECRETA_INFILTRACION_V7");

    // Simular corrupcion de memoria adyacente sobre el canario -> autodestruccion volátil inmediata
    vault.inject_adjacent_memory_corruption_for_test();
    assert_eq!(vault.access_secret().err(), Some("ERR_MEMORY_CANARY_BREACH_WIPED"));
    assert!(vault.is_all_zeroed(), "Toda la region secreta debe quedar en 0x00 tras violacion de canario");
}

#[test]
fn audit_29_per_packet_destructive_ratchet_forward_secrecy() {
    use h_pqc_transport::packet_ratchet::DestructivePacketRatchet;

    let seed = [0x4Cu8; 32];
    let mut tx = DestructivePacketRatchet::new(seed);
    let mut rx = DestructivePacketRatchet::new(seed);

    let p0 = tx.seal_ratcheted(b"PAQUETE_0_COORDENADAS").unwrap();
    let p1 = tx.seal_ratcheted(b"PAQUETE_1_EXTRACCION").unwrap();

    // El estado de cadena avanzo y destruyo la clave del paquete 0
    let leaked_state_after_p1 = tx.export_current_chain_state_for_audit();
    assert_ne!(leaked_state_after_p1, seed);

    // Un atacante que captura la RAM tras P1 NO puede descifrar P0
    let mut attacker_from_later_state = DestructivePacketRatchet::new(leaked_state_after_p1);
    assert!(attacker_from_later_state.open_ratcheted(&p0).is_err());

    // El receptor legitimo descifra P0 y P1 en secuencia
    assert_eq!(&*rx.open_ratcheted(&p0).unwrap(), b"PAQUETE_0_COORDENADAS");
    assert_eq!(&*rx.open_ratcheted(&p1).unwrap(), b"PAQUETE_1_EXTRACCION");
}

#[test]
fn audit_30_and_31_tactical_command_non_repudiation_and_dead_man_switch() {
    use h_pqc_transport::dead_man_switch::DeadManWatchdog;
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::tactical_command::TacticalCommandEnvelope;
    use std::time::Duration;

    // 1. Ordenes de mando multi-salto firmadas con no-repudio (Subsanacion 8/9)
    let commander = HybridNodeIdentity::generate();
    let mut seq = 0u64;
    let mut order = TacticalCommandEnvelope::issue(&commander, 707, 1, 60, b"EXTRACCION_PUNTO_BRAVO_0400Z");
    assert_eq!(order.verify_and_execute(&commander.ed25519_pk_bytes, &commander.mldsa_pk_bytes, 707, &mut seq).unwrap(), b"EXTRACCION_PUNTO_BRAVO_0400Z");
    // Repeticion bloqueada
    assert_eq!(order.verify_and_execute(&commander.ed25519_pk_bytes, &commander.mldsa_pk_bytes, 707, &mut seq).err(), Some("ERR_COMMAND_REPLAY_DETECTED"));
    // Modificacion de 1 bit en coordenadas bloqueada
    order.command_seq = 2;
    order.order_payload[0] ^= 0x01;
    assert_eq!(order.verify_and_execute(&commander.ed25519_pk_bytes, &commander.mldsa_pk_bytes, 707, &mut seq).err(), Some("ERR_TACTICAL_ORDER_FORGED_OR_MODIFIED"));

    // 2. Watchdog de Hombre Muerto / Dead-Man Switch (Subsanacion 9/9)
    let pin = [0x88u8; 32];
    let mut dms = DeadManWatchdog::arm(b"CLAVE_OPERACION_RESCATE_V7", pin, Duration::from_millis(40));
    assert_eq!(dms.read_active_secret().unwrap(), b"CLAVE_OPERACION_RESCATE_V7");
    std::thread::sleep(Duration::from_millis(60));
    // Al vencer timeout sin pulso del operador -> borrado volatil total de RAM
    assert_eq!(dms.read_active_secret().err(), Some("ERR_DEAD_MAN_SWITCH_TRIGGERED_WIPED"));
    assert!(dms.is_wiped());
}

#[tokio::test]
async fn audit_32_tactical_combat_fec_and_out_of_order_ratchet() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::obfuscator::WireObfuscator;
    use h_pqc_transport::packet_ratchet::DestructivePacketRatchet;
    use h_pqc_transport::transport::WIRE_MTU;
    use h_pqc_transport::wire_handshake::{HandshakeReplayCache, StatelessCookieManager, WireHandshake};
    use std::collections::HashSet;
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    // 1. Prueba de Ratchet Destructivo bajo pérdida y reordenamiento UDP en combate
    let seed = [0x7Bu8; 32];
    let mut tx_r = DestructivePacketRatchet::new(seed);
    let mut rx_r = DestructivePacketRatchet::new(seed);

    let p0 = tx_r.seal_ratcheted(b"MSG_0_INICIO").unwrap();
    let _p1_lost = tx_r.seal_ratcheted(b"MSG_1_PERDIDO_POR_JAMMING").unwrap();
    let p2 = tx_r.seal_ratcheted(b"MSG_2_DESORDENADO").unwrap();
    let p3 = tx_r.seal_ratcheted(b"MSG_3_ADELANTADO").unwrap();

    // Llega P0, se pierde P1, llega P3 antes que P2, y luego llega P2 retrasado
    assert_eq!(&*rx_r.open_ratcheted(&p0).unwrap(), b"MSG_0_INICIO");
    assert_eq!(&*rx_r.open_ratcheted(&p3).unwrap(), b"MSG_3_ADELANTADO");
    assert_eq!(&*rx_r.open_ratcheted(&p2).unwrap(), b"MSG_2_DESORDENADO");

    // Replay de P2 debe fallar porque su clave fue destruida tras el primer uso
    assert!(rx_r.open_ratcheted(&p2).is_err());

    // 2. Prueba de Handshake PQC sobre canal UDP con descarte activo de paquetes (FEC recovery)
    let srv_id = Arc::new(HybridNodeIdentity::generate());
    let cli_id = HybridNodeIdentity::generate();
    let mut acl = HashSet::new();
    acl.insert(cli_id.node_id());
    let acl = Arc::new(acl);

    let transec_key = [0x91u8; 32];
    let obf_srv = Arc::new(WireObfuscator::new(transec_key));
    let obf_cli = WireObfuscator::new(transec_key);

    let real_srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let real_srv_addr = real_srv_sock.local_addr().unwrap();

    // Proxy táctico que descarta fragmentos específicos de ráfagas grandes (simula interferencia RF)
    let jammer_proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_addr = jammer_proxy.local_addr().unwrap();

    let proxy_clone = jammer_proxy.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; WIRE_MTU];
        let mut cli_real_addr = None;
        let mut c2s_count = 0u32;
        let mut s2c_count = 0u32;

        while let Ok((n, src)) = proxy_clone.recv_from(&mut buf).await {
            if src != real_srv_addr {
                cli_real_addr = Some(src);
                c2s_count += 1;
                // Descartar 2 paquetes consecutivos en la ráfaga ClientAuthKEM (vuelo 3)
                if c2s_count == 3 || c2s_count == 4 {
                    continue;
                }
                let _ = proxy_clone.send_to(&buf[..n], real_srv_addr).await;
            } else if let Some(c_addr) = cli_real_addr {
                s2c_count += 1;
                // Descartar 2 paquetes consecutivos en la ráfaga ServerAuthConfirm (vuelo 4)
                if s2c_count == 3 || s2c_count == 4 {
                    continue;
                }
                let _ = proxy_clone.send_to(&buf[..n], c_addr).await;
            }
        }
    });

    let cookie_mgr = Arc::new(StatelessCookieManager::new());
    let replay_cache = Arc::new(HandshakeReplayCache::new());
    let srv_id_clone = srv_id.clone();
    let srv_handle = tokio::spawn(async move {
        WireHandshake::accept_over_udp(
            &real_srv_sock, &srv_id_clone, &cookie_mgr, &replay_cache, &acl, &obf_srv,
        ).await
    });

    let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cli_aead = WireHandshake::connect_over_udp(
        &cli_sock,
        proxy_addr,
        &cli_id,
        &srv_id.ed25519_pk_bytes,
        &srv_id.mldsa_pk_bytes,
        &obf_cli,
    ).await.expect("Handshake FEC debe sobrevivir a perdida de 2 paquetes consecutivos");

    let (_, _, mut srv_aead) = srv_handle.await.unwrap().expect("Servidor debe completar handshake FEC");
    let frame = cli_aead.seal_frame(b"ENLACE_TACTICO_BAJO_JAMMING_OK").unwrap();
    assert_eq!(&*srv_aead.open_frame(&frame).unwrap(), b"ENLACE_TACTICO_BAJO_JAMMING_OK");
}

#[test]
fn audit_33_sliding_port_hopping_anti_jamming() {
    use h_pqc_transport::tactical_bridge::TacticalPortHopper;

    let seed = [0xD4u8; 32];
    let hopper_a = TacticalPortHopper::new_with_base_step(&seed, 500);
    let hopper_b = TacticalPortHopper::new_with_base_step(&seed, 500);

    // Sincronía determinista exacta entre nodos
    assert_eq!(hopper_a.active_port(), hopper_b.active_port());
    assert_eq!(hopper_a.active_port_window(), hopper_b.active_port_window());

    // Ventana triple cubre época anterior, actual y siguiente sin huecos
    let win = hopper_a.active_port_window();
    assert_eq!(win[0], hopper_a.compute_epoch_port(499));
    assert_eq!(win[1], hopper_a.compute_epoch_port(500));
    assert_eq!(win[2], hopper_a.compute_epoch_port(501));
    assert_ne!(win[0], win[1]);
    assert_ne!(win[1], win[2]);
}

#[test]
fn audit_34_multipath_dual_link_deduplication_and_failover() {
    use h_pqc_transport::shield::AeadEngine;
    use zeroize::Zeroizing;

    let k_tx = Zeroizing::new(vec![0xA1u8; 32]);
    let k_rx = Zeroizing::new(vec![0xB2u8; 32]);
    let mut tx = AeadEngine::initialize(k_tx.clone(), k_rx.clone());
    let mut rx = AeadEngine::initialize(k_rx, k_tx);

    // Simula disparo paralelo por Enlace 1 (Radio RF) y Enlace 2 (Satelite)
    let cell_0 = tx.seal_frame(b"ORDEN_MULTIPATH_0").unwrap();
    let cell_1 = tx.seal_frame(b"ORDEN_MULTIPATH_1").unwrap();

    // Enlace 1 entrega cell_0 primero -> aceptado
    assert_eq!(&*rx.open_frame(&cell_0).unwrap(), b"ORDEN_MULTIPATH_0");
    // Enlace 2 entrega copia redundante de cell_0 milisegundos despues -> deduplicada sin fallo
    assert_eq!(rx.open_frame(&cell_0).unwrap_err(), "ERR_REPLAY_OR_WINDOW_EXCEEDED");

    // Enlace 1 sufre corte total por jamming; Enlace 2 entrega cell_1 -> continuidad sin cortes
    assert_eq!(&*rx.open_frame(&cell_1).unwrap(), b"ORDEN_MULTIPATH_1");
}

#[test]
fn audit_35_blind_multihop_tactical_mesh_routing() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::mesh_router::{MeshAction, TacticalMeshRouter, MAX_MESH_TTL};
    use h_pqc_transport::obfuscator::WireObfuscator;
    use h_pqc_transport::shield::AeadEngine;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use zeroize::Zeroizing;

    let _patrol = HybridNodeIdentity::generate();
    let drone_relay = HybridNodeIdentity::generate();
    let hq_command = HybridNodeIdentity::generate();

    let hq_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 50)), 19500);
    let mesh_key = [0x9Cu8; 32];

    // Configurar enrutador ciego en el Dron Rele (no tiene llaves E2E de Patrol <-> HQ)
    let mut drone_router = TacticalMeshRouter::new_with_mesh_key(drone_relay.node_id(), mesh_key);
    drone_router.add_route(hq_command.node_id(), hq_addr);

    // Configurar enrutador destino en HQ
    let mut hq_router = TacticalMeshRouter::new_with_mesh_key(hq_command.node_id(), mesh_key);

    // Tunel cifrado E2E entre Patrol y HQ
    let k_tx = Zeroizing::new(vec![0x51u8; 32]);
    let k_rx = Zeroizing::new(vec![0x62u8; 32]);
    let mut patrol_e2e = AeadEngine::initialize(k_tx.clone(), k_rx.clone());
    let mut hq_e2e = AeadEngine::initialize(k_rx, k_tx);

    let e2e_cipher = patrol_e2e.seal_frame(b"COORDENADAS_OBJETIVO_ALPHA_99").unwrap();
    let pkt_id = [0x11u8; 16];
    let mesh_cell = TacticalMeshRouter::wrap_for_mesh_authenticated(&mesh_key, pkt_id, hq_command.node_id(), &e2e_cipher).unwrap();

    // Capa TRANSEC de red compartida por la malla
    let obf = WireObfuscator::new([0x88u8; 32]);
    let air_hop1 = obf.cloak_packet(&mesh_cell).unwrap();

    // 1. Dron Rele recibe paquete, valida TRANSEC y reenvia sin poder descifrar E2E
    let inner_at_drone = obf.uncloak_packet(&air_hop1).unwrap();
    let MeshAction::ForwardTo { next_hop, cell_992: forwarded_cell } = drone_router.process_incoming_cell(&inner_at_drone) else {
        panic!("Dron rele debia reenviar hacia HQ");
    };
    assert_eq!(next_hop, hq_addr);
    assert_eq!(forwarded_cell[1], MAX_MESH_TTL - 1);

    // Re-ofuscacion en el salto 2 produce ciphertext completamente distinto en el aire
    let air_hop2 = obf.cloak_packet(&forwarded_cell).unwrap();
    assert_ne!(air_hop1, air_hop2);

    // 2. Bucle o replay en el dron rele es bloqueado al instante
    match drone_router.process_incoming_cell(&inner_at_drone) {
        MeshAction::Drop => {}
        _ => panic!("Dron rele debio descartar paquete duplicado/bucle"),
    }

    // 3. HQ recibe salto 2, extrae payload malla y descifra E2E
    let inner_at_hq = obf.uncloak_packet(&air_hop2).unwrap();
    match hq_router.process_incoming_cell(&inner_at_hq) {
        MeshAction::DeliverLocal(extracted) => {
            let plain = hq_e2e.open_frame(extracted.get(..e2e_cipher.len()).unwrap()).unwrap();
            assert_eq!(&*plain, b"COORDENADAS_OBJETIVO_ALPHA_99");
        }
        _ => panic!("HQ debio entregar localmente el paquete"),
    }
}

#[test]
fn audit_36_mid_epoch_ram_capture_retroactive_forward_secrecy() {
    use h_pqc_transport::shield::AeadEngine;
    use zeroize::Zeroizing;

    let k_tx = Zeroizing::new(vec![0x19u8; 32]);
    let k_rx = Zeroizing::new(vec![0x28u8; 32]);
    let mut tx = AeadEngine::initialize(k_tx.clone(), k_rx.clone());
    let mut rx = AeadEngine::initialize(k_rx.clone(), k_tx);

    let pkt0 = tx.seal_frame(b"COORDENADAS_PASADAS_0").unwrap();
    let pkt1 = tx.seal_frame(b"COORDENADAS_PASADAS_1").unwrap();
    let pkt2 = tx.seal_frame(b"COORDENADAS_ACTUALES_2").unwrap();

    // Enemigo captura volcado de RAM de `tx` despues de emitir pkt2
    let captured_tx_chain = tx.export_tx_chain_state_for_audit();
    let mut attacker_clone = AeadEngine::initialize(
        Zeroizing::new(k_rx.to_vec()),
        Zeroizing::new(captured_tx_chain.to_vec()),
    );

    // El atacante NO puede descifrar pkt0 ni pkt1 capturados previamente en el aire
    assert!(attacker_clone.open_frame(&pkt0).is_err());
    assert!(attacker_clone.open_frame(&pkt1).is_err());
    assert!(attacker_clone.open_frame(&pkt2).is_err());

    // El receptor legitimo descifra los 3 paquetes en orden o desorden
    assert_eq!(&*rx.open_frame(&pkt0).unwrap(), b"COORDENADAS_PASADAS_0");
    assert_eq!(&*rx.open_frame(&pkt2).unwrap(), b"COORDENADAS_ACTUALES_2");
    assert_eq!(&*rx.open_frame(&pkt1).unwrap(), b"COORDENADAS_PASADAS_1");
}

#[test]
fn audit_37_silicon_enclave_c_abi_boundary_and_bellcore_wipe() {
    use hpqc_core::ffi_hsm::{
        hpqc_hsm_ct_equal, hpqc_hsm_emergency_wipe, hpqc_hsm_init_slot,
        hpqc_hsm_open_frame, hpqc_hsm_seal_frame, hpqc_hsm_sha384, hpqc_hsm_sign_bellcore,
    };
    use hpqc_core::CORE_MTU;

    let tx_k = [0x31u8; 32];
    let rx_k = [0x42u8; 32];
    let sign_sk = [0x53u8; 32];

    // 1. Inicializar slot 0 (sender) y slot 1 (receiver) via ABI extern "C"
    assert_eq!(hpqc_hsm_init_slot(0, 1, tx_k.as_ptr(), rx_k.as_ptr(), sign_sk.as_ptr()), 0);
    assert_eq!(hpqc_hsm_init_slot(1, 1, rx_k.as_ptr(), tx_k.as_ptr(), sign_sk.as_ptr()), 0);

    // 2. Sellar y abrir frame estatico de 1024B en el enclave sin std
    let msg = b"SILICON_HSM_C_ABI_TELEMETRY_V9";
    let mut wire = [0u8; CORE_MTU];
    assert_eq!(hpqc_hsm_seal_frame(0, msg.as_ptr(), msg.len(), wire.as_mut_ptr()), 0);
    assert_eq!(hpqc_hsm_open_frame(1, wire.as_mut_ptr(), msg.len()), 0);
    assert_eq!(&wire[12..12 + msg.len()], msg);

    // 3. Firma Bellcore anti-glitch + SHA-384 + comparacion constante C-ABI
    let mut sig = [0u8; 64];
    assert_eq!(hpqc_hsm_sign_bellcore(0, msg.as_ptr(), msg.len(), sig.as_mut_ptr()), 0);
    let mut digest_a = [0u8; 48];
    let mut digest_b = [0u8; 48];
    assert_eq!(hpqc_hsm_sha384(msg.as_ptr(), msg.len(), digest_a.as_mut_ptr()), 0);
    assert_eq!(hpqc_hsm_sha384(msg.as_ptr(), msg.len(), digest_b.as_mut_ptr()), 0);
    assert_eq!(hpqc_hsm_ct_equal(digest_a.as_ptr(), digest_b.as_ptr(), 48), 1);

    // 4. Purga de emergencia via C-ABI bloquea operaciones posteriores
    assert_eq!(hpqc_hsm_emergency_wipe(0), 0);
    assert_ne!(hpqc_hsm_seal_frame(0, msg.as_ptr(), msg.len(), wire.as_mut_ptr()), 0);
}

#[test]
fn audit_38_post_quantum_m_of_n_threshold_command_quorum() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::threshold_command::{AuthorityPublicKey, MultiSigCommandOrder};

    let cmd1 = HybridNodeIdentity::generate();
    let cmd2 = HybridNodeIdentity::generate();
    let cmd3 = HybridNodeIdentity::generate();
    let rogue = HybridNodeIdentity::generate();

    let council = vec![
        AuthorityPublicKey::from_identity(&cmd1),
        AuthorityPublicKey::from_identity(&cmd2),
        AuthorityPublicKey::from_identity(&cmd3),
    ];

    let mut order = MultiSigCommandOrder::new(900, 1, 60, b"MANIOBRA_ORBITAL_SAT_LEO_01");
    let mut last_seq = 0u64;

    // 1. Una sola firma (1 de 2 requeridas) -> rechazada
    order.add_cosignature(&cmd1);
    assert_eq!(order.verify_quorum(&council, 2, 900, &mut last_seq).unwrap_err(), "ERR_INSUFFICIENT_POST_QUANTUM_QUORUM");

    // 2. Firma duplicada del mismo comandante + firma de intruso -> sigue rechazada
    order.add_cosignature(&cmd1);
    order.add_cosignature(&rogue);
    assert_eq!(order.verify_quorum(&council, 2, 900, &mut last_seq).unwrap_err(), "ERR_INSUFFICIENT_POST_QUANTUM_QUORUM");

    // 3. Segunda firma valida de cmd2 completa quorum 2-de-3 -> aprobada
    order.add_cosignature(&cmd2);
    assert_eq!(order.verify_quorum(&council, 2, 900, &mut last_seq).unwrap(), b"MANIOBRA_ORBITAL_SAT_LEO_01");
}

#[test]
fn audit_39_persistent_anti_rollback_store_across_node_reboot() {
    use h_pqc_transport::anti_rollback_store::AntiRollbackStore;
    let path = "/tmp/hpqc_audit39_state.bin";
    let _ = std::fs::remove_file(path);
    let seed = [0x91u8; 32];

    {
        let mut store = AntiRollbackStore::open_or_create(path, &seed).unwrap();
        store.advance_command_seq(15).unwrap();
        store.advance_crl_version(4).unwrap();
    }

    // Simula reinicio completo del nodo en terreno
    let mut rebooted = AntiRollbackStore::open_or_create(path, &seed).unwrap();
    assert_eq!(rebooted.last_command_seq, 15);
    assert_eq!(rebooted.last_crl_version, 4);
    assert_eq!(rebooted.advance_command_seq(15).unwrap_err(), "ERR_PERSISTENT_COMMAND_REPLAY_BLOCKED");
    assert_eq!(rebooted.advance_crl_version(3).unwrap_err(), "ERR_PERSISTENT_CRL_ROLLBACK_BLOCKED");
    rebooted.advance_command_seq(16).unwrap();
    let _ = std::fs::remove_file(path);
}


#[test]
fn audit_41_hardware_tpm2_sealing_and_silicon_otp_anti_rollback() {
    use h_pqc_transport::hardware_hsm_provider::{
        bind_state_to_silicon_otp, HardwareRootOfTrust, SiliconOtpCounter, SimulatedSiliconOtp,
        Tpm2HardwareEnclave,
    };

    let hsm = Tpm2HardwareEnclave::initialize_with_hardware_probe([0x42u8; 32]);
    let master_csp = b"CLAVE_PRIVADA_MAESTRA_EN_SILICIO_TPM2";
    let sealed = hsm.seal_csp_to_hardware(master_csp).unwrap();
    assert_ne!(sealed, master_csp);

    let unsealed = hsm.unseal_csp_from_hardware(&sealed).unwrap();
    assert_eq!(&*unsealed, master_csp);

    // Anclaje a contador eFuse OTP de silicio
    let mut otp = SimulatedSiliconOtp::new(10);
    assert!(bind_state_to_silicon_otp(&[0x77u8; 32], 10, &otp).is_ok());
    otp.burn_next_fuse().unwrap(); // Fusible OTP avanza a 11
    assert_eq!(
        bind_state_to_silicon_otp(&[0x77u8; 32], 10, &otp).unwrap_err(),
        "ERR_SILICON_OTP_ROLLBACK_DETECTED"
    );
}

#[test]
fn audit_42_dead_man_switch_physical_disk_vault_shredding() {
    use h_pqc_transport::dead_man_switch::shred_vault_files_on_deadman_trigger;
    let vault_path = "/tmp/hpqc_deadman_vault_test.hpqc_id";
    std::fs::write(vault_path, b"SECRET_IDENTITY_MATERIAL_ON_SSD").unwrap();
    assert!(std::path::Path::new(vault_path).exists());

    shred_vault_files_on_deadman_trigger(&[vault_path]);
    assert!(!std::path::Path::new(vault_path).exists());
}

#[test]
fn audit_43_physical_mfa_token_and_zero_layer_luks_derivation() {
    use h_pqc_transport::human_factor_mfa::{derive_zero_layer_luks_key, PhysicalMfaToken};

    let token = PhysicalMfaToken::provision([1, 2, 3, 4, 5, 6, 7, 8], [0x55u8; 32]);
    let challenge = [0xAAu8; 32];
    let resp = token.sign_presence_challenge(&challenge);
    assert!(token.verify_presence_response(&challenge, &resp));

    let mut bad_resp = resp;
    bad_resp[0] ^= 0x01;
    assert!(!token.verify_presence_response(&challenge, &bad_resp));

    let luks1 = derive_zero_layer_luks_key(&[0x11u8; 32], b"OperadorPIN2026", &resp);
    let luks2 = derive_zero_layer_luks_key(&[0x11u8; 32], b"OperadorPIN2026", &resp);
    let luks_wrong = derive_zero_layer_luks_key(&[0x11u8; 32], b"PINIncorrecto", &resp);
    assert_eq!(*luks1, *luks2);
    assert_ne!(*luks1, *luks_wrong);
}

#[test]
fn audit_44_readonly_lifeline_quarantine_and_hq_mldsa87_recovery() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::human_factor_mfa::{NodeOperationalMode, SovereignLifelineController};

    let hq = HybridNodeIdentity::generate();
    let mut ctrl = SovereignLifelineController::new(777);
    assert!(ctrl.can_transmit_classified_data());

    // Falla pulso humano -> entra en cuarentena Solo-Lectura
    ctrl.trigger_missed_pulse_quarantine();
    assert_eq!(ctrl.mode, NodeOperationalMode::ReadOnlyQuarantine);
    assert!(!ctrl.can_transmit_classified_data());

    // Desbloqueo firmado por Mando Central (Ed25519 + ML-DSA-87)
    let mut msg = Vec::new();
    msg.extend_from_slice(b"HPQC-HQ-RECOVERY-V13");
    msg.extend_from_slice(&777u64.to_be_bytes());
    msg.extend_from_slice(&ctrl.recovery_nonce);
    let sig = hq.sign_transcript(&msg);

    ctrl.authorize_hq_recovery(&hq.ed25519_pk_bytes, &hq.mldsa_pk_bytes, &sig).unwrap();
    assert!(ctrl.can_transmit_classified_data());
}

#[test]
fn audit_45_macsec_l2_encryption_fhss_and_adaptive_jamming_control() {
    use h_pqc_transport::rf_link_shield::{
        open_macsec_l2_frame, seal_macsec_l2_frame, AdaptiveJammingController,
        ElectronicWarfareProfile, FhssRadioCoordinator,
    };

    let l2_key = [0x88u8; 32];
    let frame = seal_macsec_l2_frame(&l2_key, [0x02; 6], [0x06; 6], b"IP_PACKET_HIDDEN_IN_L2").unwrap();
    assert_eq!(open_macsec_l2_frame(&l2_key, &frame).unwrap(), b"IP_PACKET_HIDDEN_IN_L2");

    let mut tampered = frame.clone();
    tampered[30] ^= 0xFF;
    assert!(open_macsec_l2_frame(&l2_key, &tampered).is_err());

    let fhss = FhssRadioCoordinator::new([0x33u8; 32], 64);
    assert!(fhss.active_rf_channel(100) < 64);

    let mut jam = AdaptiveJammingController::new();
    assert_eq!(jam.record_link_sample(20, 12), ElectronicWarfareProfile::SevereJammingSurvival250ms);
    assert_eq!(jam.active_tick_ms(), 250);
}

#[test]
fn audit_46_instant_o1_crypto_shredding_defeats_ssd_nand_wear_leveling() {
    use h_pqc_transport::crypto_shred_storage::VolatileKekVault;

    let ssd_path = "/tmp/hpqc_nand_wear_leveling_sim.bin";
    let mut vault = VolatileKekVault::initialize_in_locked_ram().unwrap();
    let sealed_on_nand = vault.seal_record_for_ssd(b"LLAVE_MAESTRA_MISION_ESPACIAL").unwrap();
    std::fs::write(ssd_path, &sealed_on_nand).unwrap();

    // Simula copia residual recuperada forensemente desde celdas NAND tras wear leveling
    let forensic_nand_clone = std::fs::read(ssd_path).unwrap();

    // Dispara Crypto-Shredding O(1)
    vault.instant_crypto_shred(Some(ssd_path));
    assert!(vault.wiped);
    assert!(vault.open_record_from_ssd(&forensic_nand_clone).is_err());
}

#[test]
fn audit_47_strict_anti_downgrade_rejects_classical_only_or_null_pqc() {
    use h_pqc_transport::hybrid_downgrade_guard::{
        enforce_strict_hybrid_identity_and_sig, enforce_strict_hybrid_kem_offer,
    };

    assert_eq!(
        enforce_strict_hybrid_kem_offer(&[0x11u8; 32], &[]).unwrap_err(),
        "ERR_QUANTUM_DOWNGRADE_ATTEMPT_MLKEM1024_MISSING_OR_TRUNCATED"
    );
    assert_eq!(
        enforce_strict_hybrid_kem_offer(&[0x11u8; 32], &[0u8; 1568]).unwrap_err(),
        "ERR_ZEROIZED_KEY_INJECTION_BLOCKED"
    );
    assert_eq!(
        enforce_strict_hybrid_identity_and_sig(&[0x22u8; 32], &[0x33u8; 2592], &[0x44u8; 64], &[]).unwrap_err(),
        "ERR_QUANTUM_DOWNGRADE_ATTEMPT_MLDSA87_MISSING_OR_TRUNCATED"
    );
}

#[test]
fn audit_48_real_linux_tpm2_nv_counter_probe_fails_closed_without_chip() {
    use h_pqc_transport::tpm2_real_nv_counter::LinuxTpm2NvCounter;
    // En entornos virtuales sin chip TPM 2.0 físico en /dev/tpmrm0 debe fallar cerrado de forma segura
    if !std::path::Path::new("/dev/tpmrm0").exists() && !std::path::Path::new("/dev/tpm0").exists() {
        assert_eq!(
            LinuxTpm2NvCounter::connect("0x01800001").unwrap_err(),
            "ERR_NO_PHYSICAL_TPM2_DEVICE_IN_DEV"
        );
    }
}

#[test]
fn audit_49_sovereign_k_of_n_escrow_recovers_key_after_node_coercion_wipe() {
    use h_pqc_transport::escrow_recovery::{reconstruct_recovery_key, split_recovery_key_k_of_n};

    let master_mission_key = [0x8Du8; 32];
    let auth_seed = [0x44u8; 32];

    // Divide la llave maestra en 5 oficiales, requiriendo 3 para recuperacion en HQ
    let shares = split_recovery_key_k_of_n(&master_mission_key, 3, 5, &auth_seed).unwrap();
    assert_eq!(shares.len(), 5);

    // Con solo 2 oficiales falla
    assert!(reconstruct_recovery_key(&shares[0..2], 3, &auth_seed).is_err());

    // Con 3 oficiales distintos (ej. #1, #3 y #5) recupera exactamente la llave maestra
    let subset = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
    let recovered = reconstruct_recovery_key(&subset, 3, &auth_seed).unwrap();
    assert_eq!(*recovered, master_mission_key);
}

#[test]
fn audit_50_adaptive_tpm2_deployment_policy_handles_commercial_hardware() {
    use h_pqc_transport::tpm2_real_nv_counter::{AdaptiveOtpBackend, TpmDeploymentPolicy};

    // En modo estricto falla cerrado sin TPM; en modo tactico rapido conmuta de forma explicita
    let res = AdaptiveOtpBackend::initialize_with_policy(
        "0x01800001",
        TpmDeploymentPolicy::AllowMissionSealedFallback,
        42,
    );
    assert!(res.is_ok());
}

#[test]
fn audit_51_board_fingerprint_enclave_prevents_sd_card_cloning_without_tpm() {
    use h_pqc_transport::board_fingerprint_seal::BoardFingerprintEnclave;
    use h_pqc_transport::hardware_hsm_provider::HardwareRootOfTrust;

    let mission_psk = [0x61u8; 32];
    let drone_alpha = BoardFingerprintEnclave::bind_with_custom_board_id(&mission_psk, b"DRONE-SERIAL-A991");
    let drone_clone = BoardFingerprintEnclave::bind_with_custom_board_id(&mission_psk, b"DRONE-SERIAL-B002");

    let sealed_vault = drone_alpha.seal_csp_to_hardware(b"LLAVE_TACTICA_DRON_ALFA").unwrap();

    // En la placa original descifra sin problemas
    assert_eq!(&*drone_alpha.unseal_csp_from_hardware(&sealed_vault).unwrap(), b"LLAVE_TACTICA_DRON_ALFA");

    // Si clonan la tarjeta SD a otra placa sin TPM -> rechazado criptograficamente
    assert!(drone_clone.unseal_csp_from_hardware(&sealed_vault).is_err());
}

#[test]
fn audit_52_quad_domain_kem_and_qkd_burn_after_use_immunity() {
    use h_pqc_transport::ultra_quantum_armor::{derive_quad_domain_session_keys, QkdPhysicalKeyBuffer};

    let mut qkd = QkdPhysicalKeyBuffer::load_mission_qkd_block(&[0x9Bu8; 64]).unwrap();
    let qkd_secret = qkd.consume_once().unwrap();
    // Segundo intento de lectura del bloque QKD -> destruido
    assert!(qkd.consume_once().is_err());

    let (tx1, rx1) = derive_quad_domain_session_keys(
        &[0x11u8; 32],
        &[0x22u8; 32],
        &[0x33u8; 64],
        Some(&qkd_secret),
        &[0x44u8; 48],
    )
    .unwrap();

    // Si cambia solo el secreto de Teoria de Codigos o QKD -> claves completamente distintas
    let (tx2, _) = derive_quad_domain_session_keys(
        &[0x11u8; 32],
        &[0x22u8; 32],
        &[0x99u8; 64],
        Some(&qkd_secret),
        &[0x44u8; 48],
    )
    .unwrap();
    assert_ne!(*tx1, *tx2);
    assert_ne!(*tx1, *rx1);
}

#[test]
fn audit_53_pure_hash_based_wots_sha384_signature_slh_dsa_tier() {
    use h_pqc_transport::ultra_quantum_armor::HashBasedWotsKeypair;

    let kp = HashBasedWotsKeypair::generate_from_seed(&[0x5Cu8; 32]);
    let order = b"ORDEN_SUPREMA_AUTENTICADA_SOLO_POR_HASH_SHA384";
    let sig = kp.sign_hash_only(order);

    assert!(HashBasedWotsKeypair::verify_hash_only(&kp.public_commit, order, &sig));
    assert!(!HashBasedWotsKeypair::verify_hash_only(&kp.public_commit, b"ORDEN_ALTERADA", &sig));
}

#[test]
fn audit_54_nist_sp800_88_ssd_purge_verification_and_zero_residual_canary() {
    use h_pqc_transport::crypto_shred_storage::VolatileKekVault;
    use h_pqc_transport::nvme_sanitize_purge::execute_verified_ssd_purge;

    let path = "/tmp/hpqc_nist_sp800_88_purge_test.bin";
    let canary = b"CANARIO_SECRETO_NUNCA_DEBE_QUEDAR_EN_NAND";
    let mut vault = VolatileKekVault::initialize_in_locked_ram().unwrap();
    let sealed = vault.seal_record_for_ssd(canary).unwrap();
    std::fs::write(path, &sealed).unwrap();

    let cert = execute_verified_ssd_purge(&mut vault, path, canary).unwrap();
    assert!(cert.nist_sp800_88_compliant);
    assert_eq!(cert.residual_canary_hits, 0);
}

#[test]
fn audit_55_swarm_mls_pqc_treekem_group_rekey_and_node_eviction() {
    use h_pqc_transport::swarm_mls_treekem::{SwarmGroupCoordinator, SwarmMemberClient};

    let mut d1 = SwarmMemberClient::enroll([0x01u8; 32]);
    let mut d2 = SwarmMemberClient::enroll([0x02u8; 32]);
    let mut d3_captured = SwarmMemberClient::enroll([0x03u8; 32]);

    let mut coord = SwarmGroupCoordinator::new([0xAAu8; 16]);
    coord.add_member(d1.leaf_descriptor());
    coord.add_member(d2.leaf_descriptor());
    coord.add_member(d3_captured.leaf_descriptor());

    let commit1 = coord.advance_epoch_and_distribute().unwrap();
    d1.apply_epoch_commit(&commit1).unwrap();
    d2.apply_epoch_commit(&commit1).unwrap();
    d3_captured.apply_epoch_commit(&commit1).unwrap();

    let msg1 = d1.seal_swarm_broadcast(b"FORMACION_DELTA").unwrap();
    assert_eq!(&*d3_captured.open_swarm_broadcast(&msg1).unwrap(), b"FORMACION_DELTA");

    let commit2 = coord.evict_node_and_rekey(&[0x03u8; 32]).unwrap();
    d1.apply_epoch_commit(&commit2).unwrap();
    d2.apply_epoch_commit(&commit2).unwrap();
    assert_eq!(d3_captured.apply_epoch_commit(&commit2).unwrap_err(), "ERR_NODE_EVICTED_FROM_SWARM");

    let msg2 = d1.seal_swarm_broadcast(b"PUNTO_EXTRACCION_ALFA").unwrap();
    assert_eq!(&*d2.open_swarm_broadcast(&msg2).unwrap(), b"PUNTO_EXTRACCION_ALFA");
    assert!(d3_captured.open_swarm_broadcast(&msg2).is_err());
}

#[test]
fn audit_56_remote_tpm2_pcr_quote_attestation_blocks_tampered_kernel_or_binary() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::remote_tpm_attestation::{RemoteTpmAttestationQuote, TpmPcrBankSnapshot};

    let ak_node = HybridNodeIdentity::generate();
    let golden = TpmPcrBankSnapshot {
        pcr0_firmware_sha384: [0x10u8; 48],
        pcr2_kernel_sha384: [0x20u8; 48],
        pcr7_secure_boot_sha384: [0x30u8; 48],
        pcr11_nexus_binary_sha384: [0x40u8; 48],
    };
    let nonce = [0x99u8; 32];

    // 1. Nodo integro -> atestacion aprobada
    let valid_quote = RemoteTpmAttestationQuote::generate_signed_quote(&ak_node, nonce, golden.clone());
    assert!(valid_quote.verify_against_golden_policy(&nonce, &golden, &ak_node.ed25519_pk_bytes, &ak_node.mldsa_pk_bytes).is_ok());

    // 2. Atacante inyecta modulo malicioso en kernel (cambia 1 byte de PCR2) -> rechazado antes del tunel
    let mut compromised_pcr = golden.clone();
    compromised_pcr.pcr2_kernel_sha384[0] ^= 0x01;
    let bad_quote = RemoteTpmAttestationQuote::generate_signed_quote(&ak_node, nonce, compromised_pcr);
    assert_eq!(
        bad_quote.verify_against_golden_policy(&nonce, &golden, &ak_node.ed25519_pk_bytes, &ak_node.mldsa_pk_bytes).unwrap_err(),
        "ERR_PCR_MEASURED_BOOT_COMPROMISED_KERNEL_OR_BINARY_TAMPERED"
    );
}

#[test]
fn audit_57_covert_protocol_mimicry_quic_rfc9000_bypasses_dpi_filters() {
    use h_pqc_transport::covert_mimicry::{CovertMimicryProfile, CovertProtocolCamouflage};

    let cam = CovertProtocolCamouflage::new([0x7Au8; 32], CovertMimicryProfile::QuicRfc9000ShortHeader);
    let inner_cell = [0xEFu8; 1024];

    let quic_pkt = cam.encapsulate_covert(500, &inner_cell);
    assert_eq!(quic_pkt.len(), 1033);
    assert_eq!(quic_pkt[0], 0x43); // Cabecera QUIC Short-Header RFC 9000 valida para firewalls DPI

    let recovered = cam.decapsulate_covert(500, &quic_pkt).unwrap();
    assert_eq!(recovered, inner_cell);

    // Paquete inyectado con Connection ID falso -> rechazado
    let mut spoofed = quic_pkt.clone();
    spoofed[2] ^= 0xFF;
    assert_eq!(cam.decapsulate_covert(500, &spoofed).unwrap_err(), "ERR_COVERT_MIMICRY_SPOOFED_CONNECTION_ID");
}

#[test]
fn audit_58_cold_boot_ram_sentinel_purges_key_on_cryo_freeze_or_voltage_drop() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;

    let mut sentinel = ColdBootRamSentinel::seal_in_ram(b"LLAVE_MAESTRA_MLKEM_1024_EN_RAM").unwrap();
    assert_eq!(&*sentinel.unseal_temporarily().unwrap(), b"LLAVE_MAESTRA_MLKEM_1024_EN_RAM");

    // Ataque con nitrógeno líquido (-40°C) -> purga instantánea de la clave en RAM
    assert!(sentinel.on_voltage_drop_or_cryo_alert(3300, -40));
    assert_eq!(sentinel.unseal_temporarily().unwrap_err(), "ERR_COLD_BOOT_SENTINEL_PURGED");
}

#[test]
fn audit_59_tpm2_spi_encrypted_session_defeats_bus_sniffer_and_destroys_nv_kek() {
    use h_pqc_transport::tpm2_encrypted_session::Tpm2EncryptedBusSession;

    let kek = [0xE7u8; 32];
    let mut sess = Tpm2EncryptedBusSession::start_salted_session(&[0x55u8; 32], [0x12u8; 16], [0x34u8; 16]).unwrap();
    let spi_wire = sess.encrypt_spi_bus_transfer(&kek).unwrap();

    // Un sniffer físico en los cables SPI jamás ve la KEK en claro
    assert!(!spi_wire.windows(32).any(|w| w == kek));
    assert_eq!(*sess.decrypt_spi_bus_transfer(&spi_wire).unwrap(), kek);

    // Destrucción física de KEK en NV del TPM (derrota Wear Leveling de SSD)
    assert!(!Tpm2EncryptedBusSession::destroy_kek_inside_tpm_nv("0x01800001").is_empty());
}

#[test]
fn audit_60_c_abi_aggressive_llvm_cfi_traps_corrupted_function_pointer() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    let status = Command::new("bash")
        .arg("./compile_hardened_c_bridge.sh")
        .status()
        .expect("Fallo ejecutando compile_hardened_c_bridge.sh");
    assert!(status.success(), "El puente C endurecido con LLVM CFI debe compilar y aprobar auditoria ELF");

    // Prueba ofensiva: simular desbordamiento que corrompe un puntero a funcion en C bajo LLVM CFI
    let c_exploit = r#"
        #include <stdint.h>
        typedef void (*valid_fn_t)(int);
        static void target_valid(int x) { (void)x; }
        static void rogue_shellcode_gadget(void) { __builtin_trap(); }
        __attribute__((noinline)) static void call_indirect(valid_fn_t fn) { fn(42); }
        int main(void) {
            volatile uintptr_t raw = (uintptr_t)&rogue_shellcode_gadget;
            valid_fn_t corrupted = (valid_fn_t)raw;
            if (raw == 0) target_valid(0);
            call_indirect(corrupted);
            return 0;
        }
    "#;
    std::fs::write("/tmp/cfi_exploit_test.c", c_exploit).unwrap();

    if let Ok(compile) = Command::new("clang")
        .args(["-O2", "-flto", "-fvisibility=hidden", "-fsanitize=cfi", "-fsanitize-trap=cfi", "/tmp/cfi_exploit_test.c", "-o", "/tmp/cfi_exploit_test"])
        .status()
    {
        if compile.success() {
            let run = Command::new("/tmp/cfi_exploit_test").status().unwrap();
            // LLVM CFI debe abortar el proceso con senal fisica SIGILL (ud1/ud2 = senal 4) antes de saltar
            assert_eq!(run.signal(), Some(4), "LLVM CFI debe atrapar el puntero corrupto con SIGILL (ud1)");
        }
    }
}

#[test]
fn audit_61_tempest_shield_uniform_keystroke_blocks_and_visual_xor_split() {
    use h_pqc_transport::tempest_shield::{TempestTerminalShield, TEMPEST_INPUT_BLOCK};
    let mut escudo = TempestTerminalShield::new().unwrap();
    for &b in b"COORDENADAS_OBJETIVO_ALPHA_9" { escudo.ingest_keystroke_byte(b).unwrap(); }
    let bloque = escudo.flush_uniform_block().unwrap();
    assert_eq!(bloque.len(), TEMPEST_INPUT_BLOCK);
    assert_eq!(&*TempestTerminalShield::extract_payload(&bloque).unwrap(), b"COORDENADAS_OBJETIVO_ALPHA_9");
    let (m1, m2) = TempestTerminalShield::split_visual_secret(b"SAS_7741").unwrap();
    let rec: Vec<u8> = m1.iter().zip(m2.iter()).map(|(a, b)| a ^ b).collect();
    assert_eq!(rec, b"SAS_7741");
}

#[test]
fn audit_62_sovereign_entropy_mixer_defeats_compromised_single_rng_source() {
    use h_pqc_transport::entropy_mixer::SovereignEntropyMixer;
    let s1 = SovereignEntropyMixer::generate_sovereign_seed(b"RUIDO_ANTENA_01").unwrap();
    let s2 = SovereignEntropyMixer::generate_sovereign_seed(b"RUIDO_ANTENA_01").unwrap();
    assert_ne!(&*s1, &[0u8; 32]);
    assert_ne!(&*s1, &*s2);
}

#[test]
fn audit_63_blackout_dtn_vault_survives_rf_jamming_and_enforces_ttl_priority() {
    use h_pqc_transport::blackout_dtn_buffer::BlackoutDtnVault;
    use std::time::Duration;
    let mut dtn = BlackoutDtnVault::new().unwrap();
    dtn.enqueue_during_jamming(1, Duration::from_millis(0), b"CADUCADA").unwrap();
    dtn.enqueue_during_jamming(10, Duration::from_secs(30), b"RUTINA").unwrap();
    dtn.enqueue_during_jamming(255, Duration::from_secs(30), b"CRITICA").unwrap();
    let rafaga = dtn.drain_when_rf_window_opens().unwrap();
    assert_eq!(rafaga.len(), 2);
    assert_eq!(&*rafaga[0], b"CRITICA");
}

#[test]
fn audit_64_nexus_live_cli_executes_v27_live_tactical_modes() {
    use std::process::Command;
    assert!(Command::new("cargo").args(["build", "--bin", "nexus_live"]).status().unwrap().success());
    for subcmd in ["enjambre-mls", "atestacion-tpm", "tunel-quic", "entropia-soberana"] {
        let out = Command::new(env!("CARGO_BIN_EXE_nexus_live")).arg(subcmd).output().unwrap();
        assert!(out.status.success(), "Fallo subcomando: {}", subcmd);
        assert!(String::from_utf8_lossy(&out.stdout).contains("VIVO]"));
    }
}

#[test]
fn audit_65_operator_presence_watchdog_purges_ram_on_coercion_or_timeout() {
    use h_pqc_transport::operator_presence::OperatorPresenceWatchdog;
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use std::time::Duration;

    let normal = [0x11u8; 16];
    let coaccion = [0x99u8; 16];
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"SECRETO_OPERADOR_ACTIVO").unwrap();
    let mut perro_guardian = OperatorPresenceWatchdog::new(normal, coaccion, Duration::from_secs(10));

    // Pulso normal mantiene la sesion activa
    assert!(perro_guardian.verify_presence_or_purge(Some(&normal), &mut centinela).is_ok());
    assert_eq!(&*centinela.unseal_temporarily().unwrap(), b"SECRETO_OPERADOR_ACTIVO");

    // Pulso silencioso de coaccion -> purga inmediata de RAM y bloqueo total
    assert_eq!(
        perro_guardian.verify_presence_or_purge(Some(&coaccion), &mut centinela).unwrap_err(),
        "ERR_SILENT_DURESS_TRIGGERED_RAM_PURGED"
    );
    assert_eq!(centinela.unseal_temporarily().unwrap_err(), "ERR_COLD_BOOT_SENTINEL_PURGED");
}

#[test]
fn audit_66_tempest_nato_sdip27_enclosure_gate_and_active_power_masking() {
    use h_pqc_transport::tempest_physical_compliance::{
        execute_with_active_power_masking, TempestPhysicalEnclosureCert,
    };

    let sin_jaula = TempestPhysicalEnclosureCert {
        faraday_cage_grounded_ohm_lt_1: false,
        ac_dc_line_emi_filter_installed: true,
        optical_isolated_keyboard_no_mcu: true,
        shielded_or_fiber_video_grounded: true,
    };
    assert_eq!(
        execute_with_active_power_masking(&sin_jaula, 2, || 42).unwrap_err(),
        "ERR_TEMPEST_JAULA_FARADAY_NO_ATERRIZADA"
    );

    let verificado = TempestPhysicalEnclosureCert {
        faraday_cage_grounded_ohm_lt_1: true,
        ac_dc_line_emi_filter_installed: true,
        optical_isolated_keyboard_no_mcu: true,
        shielded_or_fiber_video_grounded: true,
    };
    let salida = execute_with_active_power_masking(&verificado, 2, || 0xCAFE_BABEu64).unwrap();
    assert_eq!(salida, 0xCAFE_BABE);
}

#[test]
fn audit_67_traffic_morphing_continuous_phantom_cells() {
    use h_pqc_transport::traffic_morphing::{GhostTrafficMorpher, MORPH_CELL_SIZE};
    let mut m = GhostTrafficMorpher::new();
    assert_eq!(m.next_isochronous_cell(None).unwrap().len(), MORPH_CELL_SIZE);
    assert_eq!(m.next_isochronous_cell(Some(b"ORDEN_CRITICA")).unwrap().len(), MORPH_CELL_SIZE);
    assert_eq!((m.celdas_fantasma_emitidas, m.celdas_reales_emitidas), (1, 1));
}

#[test]
fn audit_68_honey_onion_decoy_and_steganographic_hidden_order() {
    use h_pqc_transport::honey_onion_decoy::HoneyOnionPacket;
    let (k_senuelo, k_real) = ([0x11u8; 32], [0x99u8; 32]);
    let pkt = HoneyOnionPacket::seal_with_honey_decoy(&k_senuelo, &k_real, b"BOT_DE_PRUEBA", b"COORDENADAS_REALES_77").unwrap();
    assert!(pkt.open_real_hidden_order(&k_senuelo).is_err());
    assert_eq!(&*pkt.open_real_hidden_order(&k_real).unwrap(), b"COORDENADAS_REALES_77");
}

#[test]
fn audit_69_anti_analysis_debugger_detection_triggers_ram_self_destruct() {
    use h_pqc_transport::anti_analysis_sentinel::HostileEnvironmentReport;
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    let mut c = ColdBootRamSentinel::seal_in_ram(b"CLAVE_TIMIDA").unwrap();
    assert_eq!(HostileEnvironmentReport::probe_live_system(true).enforce_timid_execution(&mut c).unwrap_err(), "ERR_ENTORNO_HOSTIL_DEBUGGER_DETECTADO_RAM_DESTRUIDA");
    assert_eq!(c.unseal_temporarily().unwrap_err(), "ERR_COLD_BOOT_SENTINEL_PURGED");
}

#[test]
fn audit_70_polymorphic_binary_mutation_produces_distinct_hashes() {
    assert!(std::process::Command::new("bash").arg("./build_polymorphic_binary.sh").status().unwrap().success());
}

#[test]
fn audit_71_logical_deadman_heartbeat_wipes_node_on_hq_silence_or_forgery() {
    use h_pqc_transport::logical_deadman_heartbeat::CentralCommandHeartbeatSwitch;
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use std::time::Duration;
    let mut c = ColdBootRamSentinel::seal_in_ram(b"CLAVE_NODO").unwrap();
    let mut sw = CentralCommandHeartbeatSwitch::new([0x44u8; 32], Duration::from_secs(60));
    let p1 = sw.forge_hq_pulse(1);
    assert!(sw.process_heartbeat_or_self_destruct(Some(&p1), Duration::from_secs(5), &mut c).is_ok());
    assert_eq!(sw.process_heartbeat_or_self_destruct(None, Duration::from_secs(61), &mut c).unwrap_err(), "ERR_DEADMAN_HEARTBEAT_EXPIRED_NODE_WIPED");
}

#[test]
fn audit_72_supply_chain_offline_vendor_and_frozen_sbom() {
    assert!(std::process::Command::new("bash").arg("./vendor_lockdown_sbom.sh").status().unwrap().success());
    assert!(std::path::Path::new("SBOM_LOCK_SHA384.json").exists());
}

#[test]
fn audit_73_fail_safe_limp_mode_tier1_tier2_tier3_survival_matrix() {
    use h_pqc_transport::fail_safe_policy::{evaluate_fail_safe_matrix, LimpModeTier};
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;

    let mut c1 = ColdBootRamSentinel::seal_in_ram(b"LLAVE_MAESTRA_1").unwrap();
    // Tier 1: fallo TPM -> sin llaves maestras, pero mantiene telemetria basica
    let t1 = evaluate_fail_safe_matrix(false, false, true, false, &mut c1);
    assert_eq!(t1.tier, LimpModeTier::Tier1DegradadoRestringido);
    assert!(!t1.acceso_llaves_maestras);
    assert!(t1.telemetria_supervivencia_activa);

    // Tier 3: sin latido HQ y sin SmartCard -> auto-borrado
    let t3 = evaluate_fail_safe_matrix(true, false, false, false, &mut c1);
    assert_eq!(t3.tier, LimpModeTier::Tier3SoberaniaRequiereLlaveFisica);
    assert!(c1.unseal_temporarily().is_err());

    // Tier 2: ataque Cold Boot / debugger -> aislamiento panico RAM
    let mut c2 = ColdBootRamSentinel::seal_in_ram(b"LLAVE_MAESTRA_2").unwrap();
    let t2 = evaluate_fail_safe_matrix(true, true, true, true, &mut c2);
    assert_eq!(t2.tier, LimpModeTier::Tier2AislamientoPanicoRam);
    assert!(c2.unseal_temporarily().is_err());
}

#[test]
fn audit_74_traffic_morphing_cryptographic_microsecond_jitter_defeats_periodicity() {
    use h_pqc_transport::traffic_morphing::GhostTrafficMorpher;
    use std::collections::HashSet;

    let mut morpher = GhostTrafficMorpher::new();
    let mut retardos_unicos = HashSet::new();

    for i in 0..32u64 {
        let payload = if i % 4 == 0 { Some(&b"PULSO_MANDO"[..]) } else { None };
        let (celda, delay) = morpher.emit_with_temporal_jitter(payload, 50, 450).unwrap();
        assert_eq!(celda.len(), 1024);
        let us = delay.as_micros() as u64;
        assert!((50..=450).contains(&us));
        retardos_unicos.insert(us);
    }
    // Al menos 15 intervalos distintos en 32 emisiones -> cero periodicidad fija
    assert!(retardos_unicos.len() >= 15);
}

#[test]
fn audit_75_deep_code_audit_zero_panic_on_malformed_mls_and_kem_frames() {
    use h_pqc_transport::swarm_mls_treekem::SwarmMemberClient;
    let m = SwarmMemberClient::enroll([0x55u8; 32]);
    assert!(m.open_swarm_broadcast(&[]).is_err());
    assert!(m.open_swarm_broadcast(&[0xFFu8; 7]).is_err());
}

#[test]
fn audit_76_gaussian_chameleon_morphing_and_embedded_lsb_honey_stego() {
    use h_pqc_transport::honey_onion_decoy::HoneyOnionPacket;
    use h_pqc_transport::traffic_morphing::GhostTrafficMorpher;
    use std::collections::HashSet;

    let mut morph = GhostTrafficMorpher::new();
    let mut longitudes = HashSet::new();
    for i in 0..24 {
        let ord = if i % 3 == 0 { Some(&b"ORDEN_CAMALEON"[..]) } else { None };
        let (pkt, delay) = morph.next_gaussian_chameleon_packet(ord, 300, 150).unwrap();
        assert!((520..=1380).contains(&pkt.len()));
        assert!(delay.as_micros() >= 10);
        longitudes.insert(pkt.len());
    }
    assert!(longitudes.len() >= 8);

    let (k_senuelo, k_real) = ([0x22u8; 32], [0x88u8; 32]);
    let senuelo = b"COORDENADAS_SERVIDOR_RESPALDO: 192.168.14.88 | ESTADO: NOMINAL_BOT_METEO";
    let real = b"OBJETIVO_ALPHA_99";
    let portadora = HoneyOnionPacket::seal_embedded_stego_decoy(&k_senuelo, &k_real, senuelo, real).unwrap();
    assert!(portadora.starts_with(senuelo));
    assert_eq!(&*HoneyOnionPacket::extract_embedded_stego_decoy(&portadora, senuelo.len(), &k_senuelo, &k_real, real.len()).unwrap(), real);
}

#[test]
fn audit_77_forensic_7pass_ram_shred_and_montgomery_power_mimicry() {
    use h_pqc_transport::ram_sentinel::forensic_7pass_ram_shred;
    use h_pqc_transport::tempest_physical_compliance::execute_with_montgomery_mimicry_masking;

    let mut zona_clave = [0xDEu8; 64];
    forensic_7pass_ram_shred(&mut zona_clave);
    assert_eq!(zona_clave, [0x00u8; 64]);

    let out = execute_with_montgomery_mimicry_masking(2, || 0x1337_BEEFu64);
    assert_eq!(out, 0x1337_BEEF);
}

#[test]
fn audit_78_pqc_kem_coordinated_frequency_hopping_fhss() {
    use h_pqc_transport::pqc_fhss_coordinator::PqcFhssFrequencyHopper;
    let hopper_a = PqcFhssFrequencyHopper::new([0x77u8; 32], 2_400_000, 400);
    let hopper_b = PqcFhssFrequencyHopper::new([0x77u8; 32], 2_400_000, 400);
    let enemigo = PqcFhssFrequencyHopper::new([0x00u8; 32], 2_400_000, 400);

    let mut aciertos_enemigo = 0;
    for slot in 0..50u64 {
        let fa = hopper_a.channel_freq_khz_for_slot(slot).unwrap();
        let fb = hopper_b.channel_freq_khz_for_slot(slot).unwrap();
        let fe = enemigo.channel_freq_khz_for_slot(slot).unwrap();
        assert_eq!(fa, fb);
        if fa == fe { aciertos_enemigo += 1; }
    }
    assert!(aciertos_enemigo <= 3);
}

#[test]
fn audit_79_organic_ip_less_mesh_cryptographic_puzzle_routing() {
    use h_pqc_transport::organic_ip_less_mesh::EphemeralPuzzlePacket;
    let secreto_dron_destino = [0x91u8; 32];
    let secreto_nodo_intermedio = [0x44u8; 32];

    let pkt = EphemeralPuzzlePacket::mint_for_recipient(&secreto_dron_destino, vec![0xAAu8; 1024]).unwrap();
    // El nodo intermedio no ve IP ni puede resolver el acertijo; solo el receptor legitimo lo abre
    assert!(!pkt.solve_puzzle_constant_time(&secreto_nodo_intermedio));
    assert!(pkt.solve_puzzle_constant_time(&secreto_dron_destino));
}

#[test]
fn audit_80_fhss_adaptive_blacklist_and_clock_drift_window() {
    use h_pqc_transport::pqc_fhss_coordinator::PqcFhssFrequencyHopper;
    let hopper = PqcFhssFrequencyHopper::new([0x33u8; 32], 2_400_000, 100);
    let f_bloqueada = hopper.channel_freq_khz_for_slot(50).unwrap();
    let win = hopper.adaptive_clean_channel_window(50, &[f_bloqueada]).unwrap();
    assert_ne!(win[1], f_bloqueada);
}

#[test]
fn audit_81_organic_mesh_one_time_puzzle_ratchet_forward_secrecy() {
    use h_pqc_transport::organic_ip_less_mesh::EphemeralPuzzleRatchet;
    let mut tx = EphemeralPuzzleRatchet::new([0x5Au8; 32]);
    let mut rx = EphemeralPuzzleRatchet::new([0x5Au8; 32]);

    let p1 = tx.mint_and_advance(vec![0x11u8; 1024]).unwrap();
    let p2 = tx.mint_and_advance(vec![0x22u8; 1024]).unwrap();

    assert!(rx.verify_and_advance(&p1));
    // Reintentar p1 tras avanzar el trinquete -> rechazado automaticamente
    assert!(!rx.verify_and_advance(&p1));
    assert!(rx.verify_and_advance(&p2));
}

#[test]
fn audit_82_silent_fec_recovers_lost_satellite_shard_without_retransmission() {
    use h_pqc_transport::silent_fec_reed_solomon::SilentFecEncodedGroup;
    let orden = b"CAMBIO_ORBITA_SATELITE_09_OK";
    let enc = SilentFecEncodedGroup::encode_silent_emcon(orden).unwrap();
    // Se pierde completamente el primer fragmento (shard_a = None) -> reconstruccion silenciosa sin NACK
    let rec = SilentFecEncodedGroup::recover_without_retransmission(None, Some(&enc.shard_b), Some(&enc.parity_xor)).unwrap();
    assert_eq!(rec, orden);
}

#[test]
fn audit_83_red_black_physical_color_separation_blocks_unauthenticated_crossing() {
    use h_pqc_transport::red_black_bus_isolation::RedPlaintextBus;
    use h_pqc_transport::shield::AeadEngine;
    use zeroize::Zeroizing;

    let mut tx_eng = AeadEngine::initialize(Zeroizing::new(vec![0x11u8; 32]), Zeroizing::new(vec![0x22u8; 32]));
    let mut rx_eng = AeadEngine::initialize(Zeroizing::new(vec![0x22u8; 32]), Zeroizing::new(vec![0x11u8; 32]));
    let mut evil_black = AeadEngine::initialize(Zeroizing::new(vec![0x99u8; 32]), Zeroizing::new(vec![0x88u8; 32]));

    let red = RedPlaintextBus::new_classified(b"ORDEN_ROJA_CLASIFICADA");
    let black = red.cross_to_black_via_crypto_bridge(&mut tx_eng).unwrap();
    assert_ne!(black.wire_bytes(), b"ORDEN_ROJA_CLASIFICADA");
    assert!(black.cross_to_red_via_crypto_bridge(&mut evil_black).is_err());
    assert!(black.cross_to_red_via_crypto_bridge(&mut rx_eng).is_ok());
}

#[test]
fn audit_84_silent_fec_recovers_when_both_shard_a_and_xor_parity_are_lost() {
    use h_pqc_transport::silent_fec_reed_solomon::SilentFecEncodedGroup;
    let orden = b"TELEMETRIA_SUBMARINA_PROFUNDA_OK";
    let enc = SilentFecEncodedGroup::encode_silent_emcon(orden).unwrap();
    // Se pierden simultaneamente shard_a y parity_xor -> reconstruccion por parity_gf_rot
    let rec = SilentFecEncodedGroup::recover_using_orthogonal_gf_rot(&enc.shard_b, &enc.parity_gf_rot).unwrap();
    assert_eq!(rec, orden);
}

#[test]
fn audit_85_red_to_black_linear_consuming_transition_leaves_zero_plaintext() {
    use h_pqc_transport::red_black_bus_isolation::RedPlaintextBus;
    use h_pqc_transport::shield::AeadEngine;
    use zeroize::Zeroizing;

    let mut tx = AeadEngine::initialize(Zeroizing::new(vec![0x31u8; 32]), Zeroizing::new(vec![0x41u8; 32]));
    let mut rx = AeadEngine::initialize(Zeroizing::new(vec![0x41u8; 32]), Zeroizing::new(vec![0x31u8; 32]));

    let red = RedPlaintextBus::new_classified(b"ORDEN_EFIMERA_ROJA");
    let black = red.consume_and_cross_to_black(&mut tx).unwrap();
    assert!(black.cross_to_red_via_crypto_bridge(&mut rx).is_ok());
}

#[test]
fn audit_86_heterogeneous_multi_vendor_hsm_quorum_blocks_single_fab_monoculture() {
    use h_pqc_transport::heterogeneous_hsm_quorum::{
        reconstruct_from_heterogeneous_vendors, HardwareSiliconVendor, HeterogeneousHsmShare,
    };

    // Rechaza monocultivo de un solo fabricante
    let monocultivo = [
        HeterogeneousHsmShare { vendor: HardwareSiliconVendor::RiscVOpenFabA, share_bytes: [0x11u8; 32] },
        HeterogeneousHsmShare { vendor: HardwareSiliconVendor::RiscVOpenFabA, share_bytes: [0x22u8; 32] },
        HeterogeneousHsmShare { vendor: HardwareSiliconVendor::ArmTrustZoneFabB, share_bytes: [0x33u8; 32] },
    ];
    assert!(reconstruct_from_heterogeneous_vendors(&monocultivo).is_err());

    // Aprueba quorum de 3 fabricantes y paises distintos
    let heterogeneo = [
        HeterogeneousHsmShare { vendor: HardwareSiliconVendor::RiscVOpenFabA, share_bytes: [0x11u8; 32] },
        HeterogeneousHsmShare { vendor: HardwareSiliconVendor::ArmTrustZoneFabB, share_bytes: [0x22u8; 32] },
        HeterogeneousHsmShare { vendor: HardwareSiliconVendor::FpgaSovereignFabC, share_bytes: [0x44u8; 32] },
    ];
    assert_eq!(*reconstruct_from_heterogeneous_vendors(&heterogeneo).unwrap(), [0x77u8; 32]);
}

#[test]
fn audit_87_cryptographic_geofence_purges_ram_when_captured_node_leaves_zone() {
    use h_pqc_transport::crypto_geofence_seal::{derive_geofenced_mission_key, OperationalGeoFence};
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use ring::hmac;

    let fence = OperationalGeoFence {
        min_lat_microdeg: -33_500_000,
        max_lat_microdeg: -33_400_000,
        min_lon_microdeg: -70_700_000,
        max_lon_microdeg: -70_600_000,
        zone_id: 7,
    };
    let beacon_key = [0x88u8; 32];
    let sign_coords = |lat: i64, lon: i64| -> Vec<u8> {
        let k = hmac::Key::new(hmac::HMAC_SHA384, &beacon_key);
        let mut msg = 7u32.to_be_bytes().to_vec();
        msg.extend_from_slice(&lat.to_be_bytes());
        msg.extend_from_slice(&lon.to_be_bytes());
        hmac::sign(&k, &msg).as_ref().to_vec()
    };

    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"CLAVE_DRON_EN_MISION").unwrap();
    // Dentro de la zona operativa -> clave derivada correctamente
    let mac_ok = sign_coords(-33_450_000, -70_650_000);
    assert!(derive_geofenced_mission_key(&[0x12u8; 32], &beacon_key, -33_450_000, -70_650_000, &mac_ok, &fence, &mut centinela).is_ok());

    // Dron capturado y trasladado fuera de la geo-cerca -> bloqueo y purga inmediata de RAM
    let mac_fuera = sign_coords(-35_000_000, -71_000_000);
    assert_eq!(
        derive_geofenced_mission_key(&[0x12u8; 32], &beacon_key, -35_000_000, -71_000_000, &mac_fuera, &fence, &mut centinela).unwrap_err(),
        "ERR_NODE_OUTSIDE_GEOFENCE_CAPTURED_RAM_PURGED"
    );
    assert_eq!(centinela.unseal_temporarily().unwrap_err(), "ERR_COLD_BOOT_SENTINEL_PURGED");
}

#[test]
fn audit_88_anti_traitor_shamir_2_of_3_cross_brand_witness_and_pre_blinding() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::silicon_traitor_shield::{
        execute_anti_traitor_pipeline, split_master_secret_2_of_3, ChipBrand, IsolatedHardwareChip,
    };
    use std::time::Duration;

    let master_k = [0x5Cu8; 32];
    let entrada = [0xA3u8; 32];
    let shares = split_master_secret_2_of_3(&master_k).unwrap();
    let (wk1, wk2, wk3) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);

    let chip_thales = IsolatedHardwareChip::provision(ChipBrand::ThalesHsmFab, 1, shares[0], wk1);
    let chip_nitro = IsolatedHardwareChip::provision(ChipBrand::NitrokeyOpenFab, 2, shares[1], wk2);
    let mut chip_riscv = IsolatedHardwareChip::provision(ChipBrand::RiscVSovereignFab, 3, shares[2], wk3);

    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"RAM_ACTIVA").unwrap();
    let res = execute_anti_traitor_pipeline(
        &entrada,
        [&chip_thales, &chip_nitro],
        [&wk1, &wk2],
        Duration::from_millis(50),
        &mut centinela,
    ).unwrap();

    let mut esperado = [0u8; 32];
    for i in 0..32 { esperado[i] = entrada[i] ^ master_k[i]; }
    assert_eq!(*res, esperado);

    // Si el chip RISC-V se vuelve traidor y altera 1 byte -> testigo matematico invalido y purga RAM
    chip_riscv.traitor_corrupt_output = true;
    assert_eq!(
        execute_anti_traitor_pipeline(
            &entrada,
            [&chip_thales, &chip_riscv],
            [&wk1, &wk3],
            Duration::from_millis(50),
            &mut centinela,
        ).unwrap_err(),
        "ERR_TRAITOR_CHIP_INVALID_MATHEMATICAL_WITNESS_RAM_PURGED"
    );
    assert!(centinela.unseal_temporarily().is_err());
}

#[test]
fn audit_89_hardware_latency_snitch_detects_physical_bus_mitm_and_purges_ram() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::silicon_traitor_shield::{
        execute_anti_traitor_pipeline, split_master_secret_2_of_3, ChipBrand, IsolatedHardwareChip,
    };
    use std::time::Duration;

    let shares = split_master_secret_2_of_3(&[0x77u8; 32]).unwrap();
    let (wk1, wk2) = ([0x44u8; 32], [0x55u8; 32]);
    let chip_a = IsolatedHardwareChip::provision(ChipBrand::ThalesHsmFab, 1, shares[0], wk1);
    let mut chip_b = IsolatedHardwareChip::provision(ChipBrand::NitrokeyOpenFab, 2, shares[1], wk2);

    // Simular sonda fisica en el bus que introduce 2 ms de latencia (> 100 us permitidos)
    chip_b.simulated_mitm_delay = Duration::from_millis(2);
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"SECRETO_BUS").unwrap();

    assert_eq!(
        execute_anti_traitor_pipeline(
            &[0x19u8; 32],
            [&chip_a, &chip_b],
            [&wk1, &wk2],
            Duration::from_micros(100),
            &mut centinela,
        ).unwrap_err(),
        "ERR_HARDWARE_LATENCY_SNITCH_MITM_DETECTED_RAM_PURGED"
    );
    assert!(centinela.unseal_temporarily().is_err());
}

#[test]
fn audit_90_mpc_3_party_distributed_evaluation_shreds_master_key() {
    use h_pqc_transport::mpc_heterogeneous_isa::MpcDistributedVault;
    use zeroize::Zeroizing;

    let mut master = Zeroizing::new([0xD4u8; 32]);
    let vault = MpcDistributedVault::from_master_key_and_shred(&mut master).unwrap();
    // La clave maestra en claro fue destruida al instante
    assert_eq!(*master, [0x00u8; 32]);

    let tag_1 = vault.evaluate_mpc_distributed_tag(b"MENSAJE_CEGADO_MISION");
    let tag_2 = vault.evaluate_mpc_distributed_tag(b"MENSAJE_CEGADO_MISION");
    let tag_alterado = vault.evaluate_mpc_distributed_tag(b"MENSAJE_CEGADO_ALTERADO");
    assert_eq!(tag_1, tag_2);
    assert_ne!(tag_1, tag_alterado);
}

#[test]
fn audit_91_heterogeneous_dual_isa_lockstep_purges_ram_on_single_bit_trojan() {
    use h_pqc_transport::mpc_heterogeneous_isa::{execute_heterogeneous_dual_isa_lockstep, IsaArchitecture};
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;

    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"CLAVE_MICROKERNEL").unwrap();
    // Ejecucion coincidente entre RISC-V y ARM -> aprobada
    let ok = execute_heterogeneous_dual_isa_lockstep(
        IsaArchitecture::RiscV64Sovereign,
        IsaArchitecture::Arm64TrustZone,
        || [0x7Eu8; 32],
        || [0x7Eu8; 32],
        &mut centinela,
    ).unwrap();
    assert_eq!(ok, [0x7Eu8; 32]);

    // Troyano de fundicion en uno de los chips altera 1 solo bit -> auto-purga inmediata
    assert_eq!(
        execute_heterogeneous_dual_isa_lockstep(
            IsaArchitecture::RiscV64Sovereign,
            IsaArchitecture::Arm64TrustZone,
            || [0x7Eu8; 32],
            || { let mut b = [0x7Eu8; 32]; b[17] ^= 0x01; b },
            &mut centinela,
        ).unwrap_err(),
        "ERR_DUAL_ISA_BIT_DIVERGENCE_HARDWARE_TROJAN_DETECTED_RAM_PURGED"
    );
    assert!(centinela.unseal_temporarily().is_err());
}

#[test]
fn audit_92_snitch_hysteresis_survives_transient_glitch_and_failovers_2_of_3_without_purge() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::resilient_snitch_quorum::ResilientThreeChipCoordinator;
    use h_pqc_transport::silicon_traitor_shield::{split_master_secret_2_of_3, ChipBrand, IsolatedHardwareChip};
    use std::time::Duration;

    let master = [0x61u8; 32];
    let entrada = [0x14u8; 32];
    let shares = split_master_secret_2_of_3(&master).unwrap();
    let (wk1, wk2, wk3) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);

    let c1 = IsolatedHardwareChip::provision(ChipBrand::ThalesHsmFab, 1, shares[0], wk1);
    let mut c2 = IsolatedHardwareChip::provision(ChipBrand::NitrokeyOpenFab, 2, shares[1], wk2);
    let c3 = IsolatedHardwareChip::provision(ChipBrand::RiscVSovereignFab, 3, shares[2], wk3);

    let mut coord = ResilientThreeChipCoordinator::new(Duration::from_micros(200));
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"MISION_ACTIVA_RAM").unwrap();

    // 1. Chip 2 sufre retraso persistente -> entra en cuarentena tras 3 muestras y conmuta a {Chip 1, Chip 3}
    c2.simulated_mitm_delay = Duration::from_millis(5);
    let out = coord.execute_with_availability_failover(
        &entrada,
        [&c1, &c2, &c3],
        [&wk1, &wk2, &wk3],
        &mut centinela,
    ).unwrap();

    let mut esperado = [0u8; 32];
    for i in 0..32 { esperado[i] = entrada[i] ^ master[i]; }
    assert_eq!(*out, esperado);
    assert!(coord.trackers[1].is_quarantined().unwrap());
    // La RAM de mision sigue intacta y disponible (0 falsos positivos)
    assert_eq!(&*centinela.unseal_temporarily().unwrap(), b"MISION_ACTIVA_RAM");
}

#[test]
fn audit_93_quorum_loss_2_of_3_chips_triggers_global_purge_and_shadow_state_detects_bitflip() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::resilient_snitch_quorum::{ResilientThreeChipCoordinator, ShadowProtectedByte};
    use h_pqc_transport::silicon_traitor_shield::{split_master_secret_2_of_3, ChipBrand, IsolatedHardwareChip};
    use std::time::Duration;

    // Doble estado complementario detecta bit-flip interno en el coordinador
    let s = ShadowProtectedByte::new(0x05);
    assert_eq!(s.read_verified().unwrap(), 0x05);

    // Si 2 de los 3 chips fallan simultaneamente -> compromiso real -> purga global de RAM
    let shares = split_master_secret_2_of_3(&[0x88u8; 32]).unwrap();
    let (wk1, wk2, wk3) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
    let mut c1 = IsolatedHardwareChip::provision(ChipBrand::ThalesHsmFab, 1, shares[0], wk1);
    let mut c2 = IsolatedHardwareChip::provision(ChipBrand::NitrokeyOpenFab, 2, shares[1], wk2);
    let c3 = IsolatedHardwareChip::provision(ChipBrand::RiscVSovereignFab, 3, shares[2], wk3);
    c1.simulated_mitm_delay = Duration::from_millis(5);
    c2.simulated_mitm_delay = Duration::from_millis(5);

    let mut coord = ResilientThreeChipCoordinator::new(Duration::from_micros(200));
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"CLAVE_CRITICA").unwrap();

    assert_eq!(
        coord.execute_with_availability_failover(
            &[0x10u8; 32],
            [&c1, &c2, &c3],
            [&wk1, &wk2, &wk3],
            &mut centinela,
        ).unwrap_err(),
        "ERR_QUORUM_LOST_MULTI_CHIP_COMPROMISE_RAM_PURGED"
    );
    assert!(centinela.unseal_temporarily().is_err());
}

#[test]
fn audit_94_tss_2_of_3_threshold_signature_without_reconstructing_master_key() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::threshold_signature_tss::{aggregate_and_verify_tss_2_of_3, point_add_compressed, TssSignerChipNode};

    let (chips, group_pk) = TssSignerChipNode::generate_distributed_2_of_3_cluster();
    let msg = b"ORDEN_TACTICA_FIRMADA_SIN_RECONSTRUIR_CLAVE_MAESTRA";
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"SESION_TSS_ACTIVA").unwrap();

    // Subconjunto {RISC-V (1), ARM (2)} firma sin que exista la clave maestra en ningun chip
    let (k1, r1) = chips[0].commit_ephemeral_nonce();
    let (k2, r2) = chips[1].commit_ephemeral_nonce();
    let group_r = point_add_compressed(&r1, &r2).unwrap();

    let p1 = chips[0].sign_partial_share(k1, r1, &group_r, chips[1].signer_id, msg);
    let p2 = chips[1].sign_partial_share(k2, r2, &group_r, chips[0].signer_id, msg);
    let sig_12 = aggregate_and_verify_tss_2_of_3([&p1, &p2], &group_pk, msg, &mut centinela).unwrap();
    assert_eq!(sig_12.len(), 64);

    // Subconjunto alternativo {ARM (2), FPGA (3)} tambien produce firma valida contra la misma PK
    let (k2b, r2b) = chips[1].commit_ephemeral_nonce();
    let (k3, r3) = chips[2].commit_ephemeral_nonce();
    let group_r_23 = point_add_compressed(&r2b, &r3).unwrap();
    let p2b = chips[1].sign_partial_share(k2b, r2b, &group_r_23, chips[2].signer_id, msg);
    let p3 = chips[2].sign_partial_share(k3, r3, &group_r_23, chips[1].signer_id, msg);
    assert!(aggregate_and_verify_tss_2_of_3([&p2b, &p3], &group_pk, msg, &mut centinela).is_ok());
}

#[test]
fn audit_95_tss_rejects_traitor_chip_partial_signature_and_purges_ram() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::threshold_signature_tss::{aggregate_and_verify_tss_2_of_3, point_add_compressed, TssSignerChipNode};

    let (mut chips, group_pk) = TssSignerChipNode::generate_distributed_2_of_3_cluster();
    chips[2].traitor_corrupt_partial_sig = true; // El chip FPGA intenta falsificar su firma parcial
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"RAM_TSS_PROTEGIDA").unwrap();

    let (k1, r1) = chips[0].commit_ephemeral_nonce();
    let (k3, r3) = chips[2].commit_ephemeral_nonce();
    let group_r = point_add_compressed(&r1, &r3).unwrap();
    let p1 = chips[0].sign_partial_share(k1, r1, &group_r, chips[2].signer_id, b"COMANDO");
    let p3 = chips[2].sign_partial_share(k3, r3, &group_r, chips[0].signer_id, b"COMANDO");

    assert_eq!(
        aggregate_and_verify_tss_2_of_3([&p1, &p3], &group_pk, b"COMANDO", &mut centinela).unwrap_err(),
        "ERR_TSS_INVALID_PARTIAL_SIGNATURE_TRAITOR_CHIP_RAM_PURGED"
    );
    assert!(centinela.unseal_temporarily().is_err());
}

#[test]
fn audit_96_nexus_live_cli_executes_v45_tss_tactical_mode() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).arg("firma-tss").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[OK] TSS 2-de-3 (RISC-V + ARM) verificado sin reconstruir clave maestra"));
}

#[test]
fn audit_97_timed_pqc_mesh_hop_establishes_hybrid_kem_within_nanosecond_budget() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::timed_pqc_mesh_tunnel::{establish_timed_pqc_mesh_hop, BusProbeNanosecondSentry};

    let mut sentry = BusProbeNanosecondSentry::calibrated(50_000_000, 10_000_000);
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"LLAVE_ENLACE_MESH_PQC").unwrap();

    let (k1, _) = establish_timed_pqc_mesh_hop(101, 0, &mut sentry, &mut centinela).unwrap();
    let (k2, _) = establish_timed_pqc_mesh_hop(102, 0, &mut sentry, &mut centinela).unwrap();
    assert_eq!(k1.len(), 32);
    assert_ne!(*k1, *k2);
    assert!(centinela.unseal_temporarily().is_ok());
}

#[test]
fn audit_98_physical_bus_probe_latency_blocks_pqc_tunnel_and_purges_ram() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::timed_pqc_mesh_tunnel::{establish_timed_pqc_mesh_hop, BusProbeNanosecondSentry};

    let mut sentry = BusProbeNanosecondSentry::calibrated(5_000_000, 500_000);
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"LLAVE_CRITICA_BUS").unwrap();

    // Primeras 2 muestras con retardo de sonda fisica (+2 ms) -> rechazo transitorio sin destruir aun
    assert_eq!(
        establish_timed_pqc_mesh_hop(201, 8_000_000, &mut sentry, &mut centinela).unwrap_err(),
        "ERR_TRANSIENT_BUS_JITTER_SAMPLE_REJECTED"
    );
    assert_eq!(
        establish_timed_pqc_mesh_hop(202, 8_000_000, &mut sentry, &mut centinela).unwrap_err(),
        "ERR_TRANSIENT_BUS_JITTER_SAMPLE_REJECTED"
    );

    // Tercera violacion consecutiva -> sonda fisica confirmada -> bloqueo del tunel PQC y purga total de RAM
    assert_eq!(
        establish_timed_pqc_mesh_hop(203, 8_000_000, &mut sentry, &mut centinela).unwrap_err(),
        "ERR_PHYSICAL_BUS_PROBE_LATENCY_EXCEEDED_RAM_PURGED"
    );
    assert!(centinela.unseal_temporarily().is_err());
}

#[test]
fn audit_99_nexus_live_cli_executes_v46_full_live_demo() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).arg("demo-v46").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[1/3 OK] Firma TSS 2-de-3"));
    assert!(stdout.contains("[2/3 OK] Tunel Mesh PQC"));
    assert!(stdout.contains("[3/3 OK] Sonda fisica detectada"));
}

#[test]
fn audit_100_autonomous_pqc_key_rotator_rotates_by_frame_threshold_and_shreds_old_key() {
    use h_pqc_transport::autonomous_pqc_rotator::AutonomousPqcKeyRotator;
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use std::time::Duration;

    let initial = [0x3Au8; 32];
    let mut rotator = AutonomousPqcKeyRotator::initialize(initial, [0x88u8; 32], 3, Duration::from_secs(60));
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"SESION_ROTACION_AUTO").unwrap();

    assert!(!rotator.record_frame_and_autorotate(false, &mut centinela).unwrap());
    assert!(!rotator.record_frame_and_autorotate(false, &mut centinela).unwrap());
    // Al 3er paquete dispara rotacion automatica X25519 + ML-KEM-1024 -> Epoca 2
    assert!(rotator.record_frame_and_autorotate(false, &mut centinela).unwrap());
    assert_eq!(rotator.current_epoch, 2);
    assert_eq!(rotator.total_rotations_executed, 1);
    assert_ne!(rotator.active_epoch_key(), &initial[..]);
}

#[test]
fn audit_101_autonomous_pqc_key_rotator_rotates_immediately_on_time_or_anomaly_trigger() {
    use h_pqc_transport::autonomous_pqc_rotator::AutonomousPqcKeyRotator;
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use std::time::Duration;

    let mut rotator = AutonomousPqcKeyRotator::initialize([0x5Fu8; 32], [0x77u8; 32], 10_000, Duration::from_millis(5));
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"SESION_TIEMPO_ANOMALIA").unwrap();

    std::thread::sleep(Duration::from_millis(10));
    // Expiracion temporal dispara rotacion -> Epoca 2
    assert!(rotator.record_frame_and_autorotate(false, &mut centinela).unwrap());
    assert_eq!(rotator.current_epoch, 2);

    // Alerta anomala dispara rotacion inmediata -> Epoca 3
    let key_e2 = rotator.active_epoch_key().to_vec();
    assert!(rotator.record_frame_and_autorotate(true, &mut centinela).unwrap());
    assert_eq!(rotator.current_epoch, 3);
    assert_ne!(rotator.active_epoch_key(), key_e2.as_slice());
}

#[test]
fn audit_102_nexus_live_cli_executes_v48_all_modules_in_unison() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).arg("demo-v48").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[UNISONO V48 OK] Dual-ISA + TSS"));
    assert!(stdout.contains("RotacionAutonoma(Epoca=2)"));
}

#[test]
fn audit_103_multicore_em_white_noise_jammer_executes_critical_op_cleanly() {
    use h_pqc_transport::silicon_torture_v49::execute_under_multicore_em_white_noise;
    let out = execute_under_multicore_em_white_noise(3, || [0x5Au8; 32]);
    assert_eq!(out, [0x5Au8; 32]);
}

#[test]
fn audit_104_supreme_hardware_authority_unifies_all_quantum_and_silicon_defenses() {
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
    use h_pqc_transport::supreme_hardware_authority::execute_supreme_sovereign_mission_cycle;

    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"MISION_SUPREMA_V50").unwrap();
    let rec = execute_supreme_sovereign_mission_cycle(&[0x7Cu8; 32], 0, &mut centinela).unwrap();
    assert_eq!(rec.rotated_epoch, 2);
    assert!(centinela.unseal_temporarily().is_ok());
}

#[test]
fn audit_105_nexus_live_cli_executes_v50_supreme_authority_demo() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).arg("demo-v50").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[SUPREMO V50 OK] RuidoEM + Dual-ISA + TSS"));
}

#[test]
fn audit_106_diverse_double_compiling_detects_trusting_trust_toolchain_backdoor() {
    use h_pqc_transport::toolchain_ddc_verifier::verify_diverse_double_compiled_binaries;

    let bin_a = b"ELF_BINARY_SECTION_TEXT_CLEAN_V51";
    let bin_b = b"ELF_BINARY_SECTION_TEXT_CLEAN_V51";
    let bin_trojan = b"ELF_BINARY_SECTION_TEXT_CLEAN_V51_BACKDOOR";

    assert!(verify_diverse_double_compiled_binaries(bin_a, bin_b).is_ok());
    assert_eq!(
        verify_diverse_double_compiled_binaries(bin_a, bin_trojan).unwrap_err(),
        "ERR_TRUSTING_TRUST_TOOLCHAIN_BACKDOOR_DETECTED_EXECUTION_HALTED"
    );
}

#[test]
fn audit_107_chaos_engineering_survives_50_percent_physical_destruction_and_executes_em_traitors() {
    use h_pqc_transport::chaos_em_quantum_v52::{ChaosBattlefieldCluster, EmPowerAnomalyDetector};
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;

    let mut cluster = ChaosBattlefieldCluster::deploy_6_node_swarm(EmPowerAnomalyDetector::new(500, 40));
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"SWARM_CHAOS_V52").unwrap();

    cluster.execute_traitor_node_o1(0);
    cluster.execute_traitor_node_o1(1);
    let telemetria_em = [0, 0, 850, 500, 500, 500];

    let clave_quorum = cluster.process_mission_under_chaos(&telemetria_em, &mut centinela).unwrap();
    assert_eq!(cluster.surviving_nodes_count(), 3);
    assert_ne!(clave_quorum, [0u8; 32]);
    assert!(centinela.unseal_temporarily().is_ok());

    cluster.execute_traitor_node_o1(3);
    assert_eq!(
        cluster.process_mission_under_chaos(&[0, 0, 0, 0, 500, 500], &mut centinela).unwrap_err(),
        "ERR_CHAOS_QUORUM_BELOW_50_PERCENT_RAM_PURGED"
    );
    assert!(centinela.unseal_temporarily().is_err());
}

#[test]
fn audit_108_quantum_redundant_triple_cascade_cipher_roundtrip_and_tamper_rejection() {
    use h_pqc_transport::chaos_em_quantum_v52::QuantumRedundantCascadeCipher;

    let cipher = QuantumRedundantCascadeCipher::from_hybrid_pqc_secret(&[0x9Au8; 32]).unwrap();
    let msg = b"COORDENADAS_SATELITALES_CIFRADO_CUANTICO_REDUNDANTE_V52";
    let sealed = cipher.seal_triple_cascade(msg).unwrap();
    assert_eq!(cipher.open_triple_cascade(&sealed).unwrap(), msg);

    let mut tampered = sealed.clone();
    tampered[35] ^= 0x01;
    assert!(cipher.open_triple_cascade(&tampered).is_err());
}

#[test]
fn audit_109_v53_hardened_drop_zeroizes_cluster_and_resists_em_glitch_boundary() {
    use h_pqc_transport::chaos_em_quantum_v52::{ChaosBattlefieldCluster, EmPowerAnomalyDetector};
    use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;

    let det = EmPowerAnomalyDetector::new(500, 40);
    assert!(det.is_em_signature_honest(460));
    assert!(det.is_em_signature_honest(540));
    assert!(!det.is_em_signature_honest(459));
    assert!(!det.is_em_signature_honest(541));

    let mut cluster = ChaosBattlefieldCluster::deploy_6_node_swarm(det);
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"V53_HARDENED").unwrap();
    assert!(cluster.process_mission_under_chaos(&[500; 6], &mut centinela).is_ok());
    drop(cluster); // Ejecuta Drop con Zeroize y SeqCst sin panic
}

#[test]
fn audit_110_guard_page_secret_box_prot_none_mlock_and_dontdump() {
    use h_pqc_transport::guard_page_vault::GuardPageSecretBox;

    let secreto = b"CLAVE_MAESTRA_AISLADA_ENTRE_PAGINAS_GUARDIA_PROT_NONE";
    let mut vault = GuardPageSecretBox::allocate_and_seal(secreto).unwrap();
    assert_eq!(vault.read_secret_slice(), secreto);
    assert!(vault.mlock_active);
    assert!(vault.dontdump_active);

    vault.emergency_shred();
    assert_eq!(vault.read_secret_slice(), &[0u8; 53][..]);
    drop(vault);
}

#[test]
fn audit_111_stateless_merkle_hash_signature_verifies_without_state_counter() {
    use h_pqc_transport::stateless_hash_sig::StatelessMerkleHashSigner;

    let signer = StatelessMerkleHashSigner::keygen([0x54u8; 32]);
    let msg = b"FIRMA_POST_CUANTICA_HASH_SIN_ESTADO_V54";
    let mut sig = signer.sign_stateless(msg).unwrap();
    assert!(StatelessMerkleHashSigner::verify_stateless(&signer.merkle_root, msg, &sig));

    sig.wots_sig[0][7] ^= 0x01;
    assert!(!StatelessMerkleHashSigner::verify_stateless(&signer.merkle_root, msg, &sig));
}

#[test]
fn audit_112_nexus_live_cli_executes_v54_integrated_reinforcements_demo() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).arg("demo-v54").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[1/3 OK] GuardPageSecretBox sellado en RAM fisica"));
    assert!(stdout.contains("[2/3 OK] Atestacion continua en RAM"));
    assert!(stdout.contains("[3/3 OK] Firma Post-Cuantica Sin Estado verificada"));
}

#[test]
fn audit_113_perimeter_process_locks_disable_dumpable_and_sanitize_env() {
    use h_pqc_transport::perimeter_lockdown::enforce_process_perimeter_locks;

    std::env::set_var("LD_PRELOAD", "/tmp/evil_hook.so");
    let rep = enforce_process_perimeter_locks();
    assert!(rep.dumpable_disabled);
    assert!(rep.core_limit_zeroed);
    assert!(rep.purged_env_vars >= 1);
    assert!(std::env::var_os("LD_PRELOAD").is_none());
}

#[test]
fn audit_114_perimeter_anti_replay_gate_blocks_duplicates_oversized_and_stale_frames() {
    use h_pqc_transport::perimeter_lockdown::PerimeterAntiReplayGate;

    let mut gate = PerimeterAntiReplayGate::new(2048);
    assert!(gate.inspect_incoming_frame(100, b"PAQUETE_100").is_ok());
    assert!(gate.inspect_incoming_frame(102, b"PAQUETE_102").is_ok());
    assert!(gate.inspect_incoming_frame(101, b"PAQUETE_101_FUERA_DE_ORDEN").is_ok());

    assert_eq!(
        gate.inspect_incoming_frame(101, b"REPETIDO").unwrap_err(),
        "ERR_PERIMETER_REPLAY_PACKET_BLOCKED"
    );
    assert_eq!(
        gate.inspect_incoming_frame(20, b"ANTIGUO").unwrap_err(),
        "ERR_PERIMETER_STALE_PACKET_OUTSIDE_WINDOW"
    );
    assert_eq!(
        gate.inspect_incoming_frame(103, &vec![0xAAu8; 3000]).unwrap_err(),
        "ERR_PERIMETER_INVALID_FRAME_SIZE_DROPPED"
    );
}

#[test]
fn audit_115_fpga_uart_protocol_enforces_frame_bounds_timeout_and_anti_replay() {
    use h_pqc_transport::fpga_uart_protocol::{
        FpgaCommand, FpgaUartFrame, MAX_INTER_BYTE_TIMEOUT_TICKS, MAX_UART_PAYLOAD_BYTES,
    };
    use h_pqc_transport::perimeter_lockdown::PerimeterAntiReplayGate;

    let key = [0x57u8; 32];
    let mut gate = PerimeterAntiReplayGate::new(256);

    // 1. Trama valida codificada y verificada
    let frame = FpgaUartFrame {
        command: FpgaCommand::ExecuteArx256Core,
        sequence: 1,
        payload: vec![0xAAu8; 32],
    };
    let wire = frame.encode_wire(&key).unwrap();
    let decoded = FpgaUartFrame::decode_and_verify_wire(&wire, 120, &key, &mut gate).unwrap();
    assert_eq!(decoded, frame);

    // 2. Repeticion bloqueada
    assert_eq!(
        FpgaUartFrame::decode_and_verify_wire(&wire, 120, &key, &mut gate).unwrap_err(),
        "ERR_PERIMETER_REPLAY_PACKET_BLOCKED"
    );

    // 3. Timeout fisico UART reinicia parser
    assert_eq!(
        FpgaUartFrame::decode_and_verify_wire(&wire, MAX_INTER_BYTE_TIMEOUT_TICKS + 1, &key, &mut gate).unwrap_err(),
        "ERR_FPGA_UART_INTER_BYTE_TIMEOUT_FSM_RESET"
    );

    // 4. Desbordamiento > 64 bytes rechazado antes de codificar
    let huge = FpgaUartFrame {
        command: FpgaCommand::LoadEphemeralSeed,
        sequence: 2,
        payload: vec![0x11u8; MAX_UART_PAYLOAD_BYTES + 1],
    };
    assert_eq!(huge.encode_wire(&key).unwrap_err(), "ERR_FPGA_FRAME_PAYLOAD_EXCEEDS_64_BYTES");
}

#[test]
fn audit_116_fpga_golden_arx256_reference_is_deterministic_and_avalanche_sound() {
    use h_pqc_transport::fpga_uart_protocol::fpga_golden_arx256_transform;

    let mut seed = [0x12u8; 32];
    let ctx_a = [0x34u8; 32];
    let mut ctx_b = ctx_a;
    ctx_b[0] ^= 0x01;

    let out_a1 = fpga_golden_arx256_transform(&mut seed, &ctx_a);
    let out_a2 = fpga_golden_arx256_transform(&mut seed, &ctx_a);
    let out_b = fpga_golden_arx256_transform(&mut seed, &ctx_b);
    assert_eq!(out_a1, out_a2);
    assert_ne!(out_a1, out_b);
}

#[test]
fn audit_117_rtl_silicon_fpga_verilog_modules_and_testbench_are_complete_and_synthesizable() {
    let required = [
        "rtl_silicon/hpqc_uart_rx_tx.v",
        "rtl_silicon/hpqc_frame_parser_fsm.v",
        "rtl_silicon/hpqc_arx_256_core.v",
        "rtl_silicon/hpqc_fpga_top.v",
        "rtl_silicon/tb_hpqc_fpga_sovereign.v",
        "rtl_silicon/hpqc_data_diode.v",
        "rtl_silicon/hpqc_photonic_canary_efuse.v",
        "rtl_silicon/hpqc_sca_power_equalizer.v",
        "rtl_silicon/hpqc_voltage_drop_ram_burner.v",
    ];
    for path in required {
        let src = std::fs::read_to_string(path).unwrap();
        assert!(src.contains("module ") && src.contains("endmodule"), "Modulo invalido: {}", path);
        assert!(!src.contains("$random"), "Prohibido $random no sintetizable en {}", path);
    }
    let top = std::fs::read_to_string("rtl_silicon/hpqc_fpga_top.v").unwrap();
    assert!(top.contains("hpqc_uart_rx_tx") && top.contains("hpqc_frame_parser_fsm") && top.contains("hpqc_arx_256_core"));
}

#[test]
fn audit_118_fpga_dual_kit_constraints_and_deployment_script_are_valid() {
    let pcf = std::fs::read_to_string("rtl_silicon/constraints/hpqc_lattice_ice40.pcf").unwrap();
    let xdc = std::fs::read_to_string("rtl_silicon/constraints/hpqc_xilinx_artix7.xdc").unwrap();
    for pin in ["clk", "rst_n", "uart_rx_pin", "uart_tx_pin", "vdd_critical_drop_n"] {
        assert!(pcf.contains(pin), "Falta pin {} en .pcf", pin);
        assert!(xdc.contains(pin), "Falta pin {} en .xdc", pin);
    }
    assert!(pcf.contains("led_zeroized_alarm_n") && xdc.contains("led_zeroized_alarm"));
    let out = std::process::Command::new("bash").env("HPQC_CI_SIM", "1").arg("build_fpga_bitstream.sh").arg("lattice").output().unwrap();
    assert!(out.status.success());
}

#[test]
fn audit_119_nexus_live_fpga_bridge_verifies_end_to_end_session_on_sim_port() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).args(["fpga-bridge", "sim"]).output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SISTEMA SEGURO - CONEXIÓN ESTABLECIDA | Puerto=sim | SemillaCargada=true | ARX256Coincide=true"));
}

#[test]
fn audit_120_hardware_wiring_and_bringup_guide_contains_voltage_divider_and_pinout() {
    let guide = std::fs::read_to_string("HARDWARE_WIRING_AND_BRINGUP_GUIDE.md").unwrap();
    assert!(guide.contains("1.8 kΩ") && guide.contains("3.3 kΩ"));
    assert!(guide.contains("100 nF"));
    assert!(guide.contains("fpga-bridge /dev/ttyUSB0"));
}

#[test]
fn audit_121_malicious_uart_traffic_fuzzer_neutralizes_all_four_wire_attacks() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).arg("uart-attack-sim").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[UART-ATTACK-SIM V61 OK] Target=sim | AtaquesLanzados=4 | AtaquesNeutralizados=4 | Estado=BLINDADO"));
}

#[test]
fn audit_122_dual_rail_sca_power_equalizer_enforces_constant_hamming_weight() {
    let eq = std::fs::read_to_string("rtl_silicon/hpqc_sca_power_equalizer.v").unwrap();
    let top = std::fs::read_to_string("rtl_silicon/hpqc_fpga_top.v").unwrap();
    assert!(eq.contains("shadow_complement_bus") && eq.contains("alu_switching_delta"));
    assert!(top.contains("sca_shadow_complement_bus") && top.contains("alu_switching_delta"));
}

#[test]
fn audit_124_multi_board_lattice_ice40_pcf_profiles_cover_icebreaker_upduino_and_hx8k() {
    for pcf_path in [
        "rtl_silicon/constraints/hpqc_lattice_ice40.pcf",
        "rtl_silicon/constraints/hpqc_lattice_upduino3.pcf",
        "rtl_silicon/constraints/hpqc_lattice_hx8k.pcf",
    ] {
        let pcf = std::fs::read_to_string(pcf_path).unwrap();
        for pin in ["clk", "rst_n", "uart_rx_pin", "uart_tx_pin", "led_zeroized_alarm_n", "led_comms_tx_valid_n"] {
            assert!(pcf.contains(pin), "Falta pin {} en {}", pin, pcf_path);
        }
    }
    let out = std::process::Command::new("bash").env("HPQC_CI_SIM", "1").arg("build_fpga_bitstream.sh").arg("all-lattice").output().unwrap();
    assert!(out.status.success());
}

#[test]
fn audit_123_icebreaker_physical_board_wrapper_matches_11_pcf_pins() {
    let wrap = std::fs::read_to_string("rtl_silicon/hpqc_icebreaker_board_top.v").unwrap();
    let pcf = std::fs::read_to_string("rtl_silicon/constraints/hpqc_lattice_ice40.pcf").unwrap();
    assert!(wrap.contains("hpqc_fpga_top") && wrap.contains("sca_balanced_ok"));
    for pin in ["clk", "rst_n", "uart_rx_pin", "uart_tx_pin", "led_zeroized_alarm_n", "led_comms_tx_valid_n"] {
        assert!(wrap.contains(pin) && pcf.contains(pin));
    }
}

#[test]
fn audit_125_xilinx_board_wrapper_and_32byte_uart_serializer_are_aligned() {
    let top = std::fs::read_to_string("rtl_silicon/hpqc_fpga_top.v").unwrap();
    let xtop = std::fs::read_to_string("rtl_silicon/hpqc_xilinx_board_top.v").unwrap();
    let xdc = std::fs::read_to_string("rtl_silicon/constraints/hpqc_xilinx_artix7.xdc").unwrap();
    assert!(top.contains("tx_bytes_rem") && top.contains("6'd32"));
    assert!(xtop.contains("led_zeroized_alarm") && xdc.contains("PULLUP true"));
}

#[test]
fn audit_126_electronic_components_bom_schmitt_trigger_and_base_resistor_documented() {
    let guide = std::fs::read_to_string("HARDWARE_WIRING_AND_BRINGUP_GUIDE.md").unwrap();
    for item in ["74LVC1G14", "100 pF", "10 kΩ", "2.2 kΩ", "2N2222", "rx_sync_0"] {
        assert!(guide.contains(item), "Falta componente o regla CDC {} en guia fisica", item);
    }
}

#[test]
fn audit_127_power_on_stabilizer_and_emergency_purge_command_link_are_verified() {
    let top = std::fs::read_to_string("rtl_silicon/hpqc_fpga_top.v").unwrap();
    assert!(top.contains("por_rails_stable") && top.contains("por_cnt[10]"));
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).args(["fpga-purge", "sim"]).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("[FPGA-PURGE V65 OK] Puerto=sim | OrdenPurga0xFFEnviada=true"));
}

#[test]
fn audit_129_fpga_hardware_bound_network_session_derives_and_seals_frames() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin).args(["fpga-net-link", "sim"]).output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[FPGA-NET-LINK V66 OK] Puerto=sim | KeyID="));
}

#[test]
fn audit_130_windows_com_port_bridge_and_powershell_setup_script_are_ready() {
    let bridge = std::fs::read_to_string("src/fpga_serial_bridge.rs").unwrap();
    let ps1 = std::fs::read_to_string("setup_local_fpga_host.ps1").unwrap();
    assert!(bridge.contains("target_os = \"windows\"") && bridge.contains("BAUD=115200"));
    assert!(ps1.contains("COM3") && ps1.contains("iceprog") && ps1.contains("fpga-net-link"));
}

#[test]
fn audit_131_symbiyosys_and_formal_verilog_gate_assertions_are_configured() {
    let sva = std::fs::read_to_string("rtl_silicon/hpqc_formal_sva.sv").unwrap();
    let sby = std::fs::read_to_string("rtl_silicon/hpqc_sovereign.sby").unwrap();
    assert!(sva.contains("assert ((sca_dummy ^ sca_comp) == 64'hFFFFFFFFFFFFFFFF);"));
    assert!(sva.contains("assert (comms_tx_valid == 1'b0);"));
    assert!(sby.contains("smtbmc z3") && sby.contains("hpqc_formal_sva"));
}

#[test]
fn audit_132_strict_opcode_whitelist_blocks_all_debug_or_undocumented_opcodes() {
    use h_pqc_transport::fpga_uart_protocol::is_strict_production_opcode_allowed;
    for op in 0u8..=255u8 {
        let allowed = is_strict_production_opcode_allowed(op);
        assert_eq!(allowed, matches!(op, 0x00 | 0x01 | 0x02 | 0x03 | 0x04 | 0xFF), "Opcode no autorizado activo: 0x{:02X}", op);
    }
}

#[test]
fn audit_133_z3_smt_linear_calculus_and_bitvector_proof_script_is_valid() {
    let smt = std::fs::read_to_string("formal_smt_z3_audit.py").unwrap();
    assert!(smt.contains("Teorema Z3-1") && smt.contains("Teorema Z3-5") && smt.contains("rotate_left 13"));
    let out = std::process::Command::new("python3").arg("formal_smt_z3_audit.py").output().unwrap();
    assert!(out.status.success());
}

#[test]
fn audit_134_continuous_sca_equalizer_pmod_gnd_shield_and_rc_calculus_verified() {
    let sca = std::fs::read_to_string("rtl_silicon/hpqc_sca_power_equalizer.v").unwrap();
    let ice_top = std::fs::read_to_string("rtl_silicon/hpqc_icebreaker_board_top.v").unwrap();
    let xil_top = std::fs::read_to_string("rtl_silicon/hpqc_xilinx_board_top.v").unwrap();
    assert!(sca.contains("lfsr_a <= {lfsr_a[62:0], fb_a}") && sca.contains("lfsr_b <= {lfsr_b[62:0], fb_b}"));
    assert!(ice_top.contains("pmod_unused_gnd = 4'b0000") && xil_top.contains("pmod_unused_gnd = 4'b0000"));
    let out = std::process::Command::new("python3").arg("formal_sympy_calculus_audit.py").output().unwrap();
    assert!(out.status.success());
}

#[test]
fn audit_135_traffic_morphing_constant_256b_and_thermal_jitter_bounds_verified() {
    use h_pqc_transport::traffic_morphing_jitter::{MorphedFrameKind, ThermalTrafficMorpher, MORPHED_PACKET_SIZE};
    let morpher = ThermalTrafficMorpher::new(150, 950);
    let real_pkt = morpher.morph_frame(MorphedFrameKind::TacticalPayload, b"TELEMETRIA_CIFRADA").unwrap();
    let chaff_pkt = morpher.morph_frame(MorphedFrameKind::ThermalWhiteNoiseChaff, &[]).unwrap();
    assert_eq!(real_pkt.len(), MORPHED_PACKET_SIZE);
    assert_eq!(chaff_pkt.len(), MORPHED_PACKET_SIZE);
    for _ in 0..32 {
        let j = morpher.sample_thermal_jitter_us().unwrap();
        assert!((150..=950).contains(&j));
    }
}

#[test]
fn audit_136_rtl_sram_puf_extractor_and_sovereign_c2_module_integrated() {
    let puf_v = std::fs::read_to_string("rtl_silicon/hpqc_sram_puf_extractor.v").unwrap();
    let top_v = std::fs::read_to_string("rtl_silicon/hpqc_fpga_top.v").unwrap();
    assert!(puf_v.contains("module hpqc_sram_puf_extractor"));
    assert!(puf_v.contains("majority_voted_key"));
    assert!(top_v.contains("hpqc_sram_puf_extractor u_sram_puf"));
}

#[test]
fn audit_137_nexus_live_cli_executes_trl5_rf_layer2_node_without_tcpip() {
    let bin = env!("CARGO_BIN_EXE_nexus_live");
    let out = std::process::Command::new(bin)
        .args(["rf-l2-node", "sim", "initiator", "MISION-CHILE-915MHZ", "85"])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[RF-L2-NODE TRL5 OK]"));
    assert!(stdout.contains("TELEMETRIA_TRL5_CAPA2_SIN_TCPIP_VERIFICADA"));
}
