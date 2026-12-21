use h_pqc_transport::{
    anti_dos_guard::{BoundedPeerRateLimiter, LinkAdmissionFilter},
    fpga_serial_bridge::AuthenticatedFpgaBusLink,
    stateless_hash_sig::StatefulMerkleHashSigner,
    transcript_kdf::{BoundHybridSessionKeys, HandshakeTranscript},
};

#[test]
fn test_v93_1_wots_boot_entropy_and_persistent_index_isolation() {
    let fixed_seed = [0x42u8; 32];

    // Dos arranques distintos con la misma semilla maestra deben generar raices Merkle independientes
    let boot_a = StatefulMerkleHashSigner::keygen(fixed_seed);
    let boot_b = StatefulMerkleHashSigner::keygen(fixed_seed);
    assert_ne!(
        boot_a.merkle_root, boot_b.merkle_root,
        "Cada arranque debe mezclar entropia fresca para evitar colisiones de hojas WOTS+"
    );

    let sig = boot_a.sign_stateless(b"ORDEN_TACTICA_01").unwrap();
    assert!(StatefulMerkleHashSigner::verify_stateless(
        &boot_a.merkle_root,
        b"ORDEN_TACTICA_01",
        &sig
    ));
    assert_eq!(boot_a.current_leaf_index(), 1);

    // Modo persistente (NVRAM / AntiRollbackStore): reanuda estrictamente desde el indice guardado
    let persisted = StatefulMerkleHashSigner::keygen_with_persistent_index(fixed_seed, 254).unwrap();
    assert_eq!(persisted.remaining_signatures(), 2);

    let s1 = persisted.sign_stateless(b"MSG_254").unwrap();
    let s2 = persisted.sign_stateless(b"MSG_255").unwrap();
    assert_eq!(s1.leaf_index, 254);
    assert_eq!(s2.leaf_index, 255);

    // La firma 256 debe ser rechazada para impedir reutilizacion de hoja
    assert!(persisted.sign_stateless(b"MSG_OVERFLOW").is_err());
}

#[test]
fn test_v93_2_transcript_binding_and_key_confirmation_anti_downgrade() {
    let ss_mlkem = [0x11u8; 32];
    let ss_x25519 = [0x22u8; 32];
    let merkle_root = [0x99u8; 48];

    // Transcripcion legitima entre Iniciador y Respondedor
    let mut tx_init = HandshakeTranscript::new("HPQC-NEXUS-V93.0.0");
    tx_init.append_message(b"CIPHER_SUITE", b"MLKEM1024-X25519-WOTS-SHA384");
    tx_init.append_ephemeral_keys(b"init_pqc_pk", b"init_ecdh_pk", b"resp_pqc_ct", b"resp_ecdh_pk");
    tx_init.append_merkle_root(&merkle_root);

    let mut tx_resp = HandshakeTranscript::new("HPQC-NEXUS-V93.0.0");
    tx_resp.append_message(b"CIPHER_SUITE", b"MLKEM1024-X25519-WOTS-SHA384");
    tx_resp.append_ephemeral_keys(b"init_pqc_pk", b"init_ecdh_pk", b"resp_pqc_ct", b"resp_ecdh_pk");
    tx_resp.append_merkle_root(&merkle_root);

    let keys_init =
        BoundHybridSessionKeys::derive_from_transcript(&tx_init, &[&ss_mlkem, &ss_x25519]).unwrap();
    let keys_resp =
        BoundHybridSessionKeys::derive_from_transcript(&tx_resp, &[&ss_mlkem, &ss_x25519]).unwrap();

    // Confirmacion mutua de clave en ambas direcciones
    let mac_c2s = keys_init.compute_initiator_confirm_mac();
    assert!(keys_resp.verify_initiator_confirm_mac(&mac_c2s));

    let mac_s2c = keys_resp.compute_responder_confirm_mac();
    assert!(keys_init.verify_responder_confirm_mac(&mac_s2c));

    // Ataque MitM de downgrade de suite criptografica: debe invalidar claves y MACs
    let mut tx_mitm = HandshakeTranscript::new("HPQC-NEXUS-V93.0.0");
    tx_mitm.append_message(b"CIPHER_SUITE", b"DOWNGRADED-LEGACY-SUITE");
    tx_mitm.append_ephemeral_keys(b"init_pqc_pk", b"init_ecdh_pk", b"resp_pqc_ct", b"resp_ecdh_pk");
    tx_mitm.append_merkle_root(&merkle_root);

    let keys_mitm =
        BoundHybridSessionKeys::derive_from_transcript(&tx_mitm, &[&ss_mlkem, &ss_x25519]).unwrap();
    assert!(!keys_mitm.verify_initiator_confirm_mac(&mac_c2s));
    assert_ne!(*keys_init.c2s_aead_key, *keys_mitm.c2s_aead_key);
}

#[test]
fn test_v93_3_authenticated_fpga_bus_anti_replay_and_tamper() {
    let bus_key = [0xABu8; 32];
    let mut host = AuthenticatedFpgaBusLink::new(bus_key);
    let mut fpga = AuthenticatedFpgaBusLink::new(bus_key);

    let frame1 = host.seal_host_to_fpga_frame(0x01, b"PROVISION_KEY_MATERIAL").unwrap();
    let frame2 = host.seal_host_to_fpga_frame(0x02, b"EXECUTE_KEM_DECAPS").unwrap();

    // 1. Entrega legitima en orden estricto
    let (op1, pay1) = fpga.open_fpga_to_host_frame(&frame1).unwrap();
    assert_eq!(op1, 0x01);
    assert_eq!(pay1, b"PROVISION_KEY_MATERIAL");

    // 2. Intento de replay de frame1 en el bus fisico -> rechazado
    assert_eq!(
        fpga.open_fpga_to_host_frame(&frame1),
        Err("ERR_FPGA_BUS_REPLAY_OR_OUT_OF_ORDER")
    );

    // 3. Manipulacion de un bit en el payload de frame2 -> rechazado por MAC
    let mut tampered = frame2.clone();
    tampered[15] ^= 0x01;
    assert_eq!(
        fpga.open_fpga_to_host_frame(&tampered),
        Err("ERR_FPGA_BUS_MAC_AUTH_FAILED")
    );

    // 4. Entrega legitima de frame2 sigue funcionando tras rechazar ataques
    let (op2, pay2) = fpga.open_fpga_to_host_frame(&frame2).unwrap();
    assert_eq!(op2, 0x02);
    assert_eq!(pay2, b"EXECUTE_KEM_DECAPS");
}

#[test]
fn test_v93_4_anti_dos_link_filter_and_bounded_rate_limiter() {
    let filter = LinkAdmissionFilter::new([0x77u8; 32]);
    let payload = b"TSS_PARTIAL_SHARE_PAYLOAD";
    let valid_tag = filter.compute_admission_tag(101, 5, payload);

    assert!(filter.should_admit_packet(101, 5, payload, &valid_tag));

    // Ruido de canal o spam externo se descarta sin disparar purgas de RAM
    let mut bad_tag = valid_tag;
    bad_tag[0] ^= 0xFF;
    assert!(!filter.should_admit_packet(101, 5, payload, &bad_tag));
    assert!(!filter.should_admit_packet(102, 5, payload, &valid_tag)); // emisor suplantado

    // Limitador de tasa acotado por ventana
    let mut limiter = BoundedPeerRateLimiter::new(2);
    assert!(limiter.check_and_record(101, 1).is_ok());
    assert!(limiter.check_and_record(101, 1).is_ok());
    assert_eq!(
        limiter.check_and_record(101, 1),
        Err("ERR_DOS_PEER_RATE_LIMIT_EXCEEDED")
    );

    // Al avanzar la ventana temporal se renueva la cuota del nodo
    assert!(limiter.check_and_record(101, 2).is_ok());
}
