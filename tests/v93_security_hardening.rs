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

    #[test]
fn test_v93_1_wots_boot_entropy_and_persistent_index_isolation() {
    let fixed_seed = [0x42u8; 32];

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

    let persisted = StatefulMerkleHashSigner::keygen_with_persistent_index(fixed_seed, 253).unwrap();
    assert_eq!(persisted.remaining_signatures(), 2);

    let s1 = persisted.sign_stateless(b"MSG_253").unwrap();
    let s2 = persisted.sign_stateless(b"MSG_254").unwrap();
    assert_eq!(s1.leaf_index, 253);
    assert_eq!(s2.leaf_index, 254);

    let s3 = persisted.sign_stateless(b"MSG_EPOCH_1_AUTO_CHAINED").unwrap();
    assert_eq!(s3.tree_epoch, 1);
    assert_eq!(s3.leaf_index, 0);
    assert!(StatefulMerkleHashSigner::verify_stateless(
        &persisted.initial_merkle_root,
        b"MSG_EPOCH_1_AUTO_CHAINED",
        &s3
    ));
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
        Err("ERR_FPGA_BUS_REPLAY_OR_ROLLBACK")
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

#[test]
fn test_v98_5_token_bucket_anti_boundary_burst_and_monotonic_time_warp() {
    use h_pqc_transport::anti_dos_guard::TokenBucketPeerLimiter;

    // Capacidad maxima = 3 tokens, recarga = 1 token por tick
    let mut tb = TokenBucketPeerLimiter::new(3, 1);

    // En tick 10 consume los 3 tokens iniciales de rafaga
    assert!(tb.try_consume_strict_monotonic(7, 10).is_ok());
    assert!(tb.try_consume_strict_monotonic(7, 10).is_ok());
    assert!(tb.try_consume_strict_monotonic(7, 10).is_ok());
    assert_eq!(
        tb.try_consume_strict_monotonic(7, 10),
        Err("ERR_DOS_PEER_RATE_LIMIT_EXCEEDED")
    );

    // Al avanzar 1 solo tick (tick 11), solo recarga 1 token (no toda la capacidad -> inmune a boundary burst)
    assert!(tb.try_consume_strict_monotonic(7, 11).is_ok());
    assert_eq!(
        tb.try_consume_strict_monotonic(7, 11),
        Err("ERR_DOS_PEER_RATE_LIMIT_EXCEEDED")
    );

    // Intento de retroceso de reloj (time-warp) -> rechazado explicitamente
    assert_eq!(
        tb.try_consume_strict_monotonic(7, 9),
        Err("ERR_DOS_NON_MONOTONIC_TICK_REPLAY")
    );
}

#[test]
fn test_v98_6_tss_guarded_drops_channel_noise_without_false_ram_purge() {
    use h_pqc_transport::{
        anti_dos_guard::{LinkAdmissionFilter, TokenBucketPeerLimiter},
        ram_sentinel::ColdBootRamSentinel,
        threshold_signature_tss::{
            aggregate_and_verify_tss_guarded, point_add_compressed, TssSignerChipNode,
        },
    };

    let (chips, group_pk) = TssSignerChipNode::generate_distributed_2_of_3_cluster();
    let msg = b"ORDEN_TSS_PROTEGIDA_CONTRA_RUIDO_DE_CANAL";
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"CLAVE_MAESTRA_INTACTA").unwrap();

    let (k1, r1) = chips[0].commit_ephemeral_nonce();
    let (k2, r2) = chips[1].commit_ephemeral_nonce();
    let group_r = point_add_compressed(&r1, &r2).unwrap();
    let p1 = chips[0].sign_partial_share(k1, r1, &group_r, chips[1].signer_id, msg);
    let p2 = chips[1].sign_partial_share(k2, r2, &group_r, chips[0].signer_id, msg);

    let filter = LinkAdmissionFilter::new([0x55u8; 32]);
    let mut limiter = TokenBucketPeerLimiter::new(5, 1);

    let tag1_ok = filter.compute_admission_tag(p1.signer_id as u32, 1, &p1.partial_s_scalar);
    let mut tag2_noise = filter.compute_admission_tag(p2.signer_id as u32, 1, &p2.partial_s_scalar);
    tag2_noise[0] ^= 0xFF; // Simula ruido electromagnetico o paquete spam no autenticado

    // 1. El paquete con etiqueta invalida se descarta SIN purgar el ColdBootRamSentinel
    let err = aggregate_and_verify_tss_guarded(
        [&p1, &p2],
        &group_pk,
        msg,
        &filter,
        &mut limiter,
        1,
        100,
        [&tag1_ok, &tag2_noise],
        &mut centinela,
    )
    .unwrap_err();
    assert_eq!(err, "ERR_TSS_UNAUTHENTICATED_CHANNEL_NOISE_DROPPED_NO_PURGE");
    assert_eq!(
        &*centinela.unseal_temporarily().unwrap(),
        b"CLAVE_MAESTRA_INTACTA",
        "El centinela de RAM NO debe purgarse por ruido de canal no autenticado"
    );

    // 2. Con ambas etiquetas de admision validas -> firma agregada verificada con exito
    let tag2_ok = filter.compute_admission_tag(p2.signer_id as u32, 1, &p2.partial_s_scalar);
    let sig = aggregate_and_verify_tss_guarded(
        [&p1, &p2],
        &group_pk,
        msg,
        &filter,
        &mut limiter,
        1,
        101,
        [&tag1_ok, &tag2_ok],
        &mut centinela,
    )
    .unwrap();
    assert_eq!(sig.len(), 64);
}

#[test]
fn test_v99_7_tme_unique_nonce_per_overwrite_at_same_physical_address() {
    use hpqc_core::tme_ram_encryption::TmeMemoryController;

    let tme = TmeMemoryController::new([0x3Au8; 32]);
    let phys_addr = 0xFFFF_8000_0020_1000;

    // Sobrescribir dos veces la MISMA direccion fisica debe generar nonces y ciphertexts distintos
    let line1 = tme.store_authenticated_to_ram(phys_addr, &[0x11u8; 32]);
    let line2 = tme.store_authenticated_to_ram(phys_addr, &[0x11u8; 32]);

    assert_ne!(
        line1.write_generation, line2.write_generation,
        "Cada escritura en la misma direccion debe avanzar write_generation"
    );
    assert_ne!(
        line1.ciphertext, line2.ciphertext,
        "Reutilizacion de nonce AES-GCM detectada al sobrescribir misma direccion fisica"
    );

    assert_eq!(tme.load_authenticated_from_ram(phys_addr, &line1).unwrap(), [0x11u8; 32]);
    assert_eq!(tme.load_authenticated_from_ram(phys_addr, &line2).unwrap(), [0x11u8; 32]);
}

#[test]
fn test_v99_8_rtl_verilog_has_no_hardcoded_default_factory_key() {
    let top = std::fs::read_to_string("rtl_silicon/hpqc_fpga_top.v").unwrap();
    let fsm = std::fs::read_to_string("rtl_silicon/hpqc_frame_parser_fsm.v").unwrap();

    assert!(top.contains("parameter [127:0] DEVICE_FACTORY_KEY = 128'd0"));
    assert!(fsm.contains("parameter [127:0] DEVICE_FACTORY_KEY = 128'd0"));
    assert!(fsm.contains("factory_key_configured"));
    assert!(!top.contains("A3F19C4B28E705D6"));
    assert!(!fsm.contains("A3F19C4B28E705D6"));
}

#[test]
fn test_v99_9_pinned_secret_box_strict_swap_or_mlock_verification() {
    use h_pqc_transport::memory_guard::PinnedSecretBox;

    let strict_box = PinnedSecretBox::try_from_slice_strict(b"CLAVE_PRIVADA_MLDSA87_ESTRICTO")
        .expect("Debe aprobar cuando mlock esta activo o swap=0");
    assert_eq!(strict_box.as_bytes(), b"CLAVE_PRIVADA_MLDSA87_ESTRICTO");
}

#[test]
fn test_v100_10_tme_multi_address_raw_read_write_consistency() {
    use hpqc_core::tme_ram_encryption::TmeMemoryController;

    let mut tme = TmeMemoryController::new([0x88u8; 32]);
    let mut cell_a = [0u8; 32];
    let mut cell_b = [0u8; 32];

    tme.store_encrypted_to_ram(0x1000, &[0xAAu8; 32], &mut cell_a);
    tme.store_encrypted_to_ram(0x2000, &[0xBBu8; 32], &mut cell_b);

    // Leer cell_a despues de escribir cell_b debe recuperar [0xAA; 32] sin desincronizacion
    assert_eq!(tme.load_decrypted_from_ram(0x1000, &cell_a), [0xAAu8; 32]);
    assert_eq!(tme.load_decrypted_from_ram(0x2000, &cell_b), [0xBBu8; 32]);
}

#[test]
fn test_v100_11_mesh_router_rejects_default_static_key_forgeries() {
    use h_pqc_transport::mesh_router::{MeshAction, TacticalMeshRouter};

    let mut router = TacticalMeshRouter::new([0x11u8; 48]);
    let forged_with_old_default =
        TacticalMeshRouter::wrap_for_mesh_authenticated(&[0x50u8; 32], [0x22u8; 16], [0x11u8; 48], b"SPOOF")
            .unwrap();

    assert!(matches!(
        router.process_incoming_cell(&forged_with_old_default),
        MeshAction::Drop
    ));
}

#[test]
fn test_v100_12_rtl_board_wrappers_propagate_factory_key_and_gf256_rejects_zero_id() {
    use h_pqc_transport::escrow_recovery::{reconstruct_recovery_key, split_recovery_key_k_of_n};

    let ice = std::fs::read_to_string("rtl_silicon/hpqc_icebreaker_board_top.v").unwrap();
    let xil = std::fs::read_to_string("rtl_silicon/hpqc_xilinx_board_top.v").unwrap();
    assert!(ice.contains(".DEVICE_FACTORY_KEY(DEVICE_FACTORY_KEY)"));
    assert!(xil.contains(".DEVICE_FACTORY_KEY(DEVICE_FACTORY_KEY)"));

    let mut shares = split_recovery_key_k_of_n(&[0x42u8; 32], 2, 3, &[0x99u8; 32]).unwrap();
    shares[0].officer_id = 0;
    assert_eq!(
        reconstruct_recovery_key(&shares[0..2], 2, &[0x99u8; 32]).unwrap_err(),
        "ERR_ZERO_ESCROW_OFFICER_ID_FORBIDDEN"
    );
}

#[test]
fn test_v106_13_tme_rejects_untracked_or_evicted_raw_addresses() {
    use hpqc_core::tme_ram_encryption::TmeMemoryController;

    let mut tme = TmeMemoryController::new([0x44u8; 32]);
    let mut cell = [0u8; 32];
    tme.store_encrypted_to_ram(0x9000, &[0xCCu8; 32], &mut cell);

    // Una direccion nunca escrita o desalojada debe fallar explicitamente sin usar gen=0
    assert_eq!(
        tme.try_load_decrypted_from_ram(0xDEAD_BEEF, &cell).unwrap_err(),
        "ERR_TME_UNTRACKED_OR_EVICTED_PHYSICAL_ADDRESS"
    );
}

#[test]
fn test_v106_14_cli_argument_sanitization_blocks_flag_injection() {
    use h_pqc_transport::nvme_sanitize_purge::{is_valid_nvme_block_device, trigger_nvme_hardware_crypto_erase};
    use h_pqc_transport::tpm2_real_nv_counter::LinuxTpm2NvCounter;

    assert_eq!(
        LinuxTpm2NvCounter::connect("--help").unwrap_err(),
        "ERR_INVALID_TPM2_NV_INDEX_PREFIX"
    );
    assert_eq!(
        LinuxTpm2NvCounter::connect("0x123456789ABCDEF").unwrap_err(),
        "ERR_INVALID_TPM2_NV_INDEX_FORMAT"
    );

    assert!(is_valid_nvme_block_device("/dev/nvme0n1"));
    assert!(!is_valid_nvme_block_device("/dev/nvme0n1 --malicious-flag"));
    assert_eq!(
        trigger_nvme_hardware_crypto_erase("/dev/nvme0n1; rm -rf /"),
        "SOFTWARE_VOLATILE_KEK_CRYPTO_SHRED_ONLY"
    );
}

#[test]
fn test_v107_15_tme_raw_cell_read_enforces_gcm_integrity_tag() {
    use hpqc_core::tme_ram_encryption::TmeMemoryController;

    let mut tme = TmeMemoryController::new([0x51u8; 32]);
    let mut cell = [0u8; 32];
    tme.store_encrypted_to_ram(0x7000, &[0x99u8; 32], &mut cell);
    assert_eq!(tme.try_load_decrypted_from_ram(0x7000, &cell).unwrap(), [0x99u8; 32]);

    // Flip 1 bit in raw RAM cell -> must be rejected by GCM tag verification
    cell[12] ^= 0x01;
    assert_eq!(
        tme.try_load_decrypted_from_ram(0x7000, &cell).unwrap_err(),
        "ERR_TME_RAM_INTEGRITY_BITFLIP_OR_REMAP_DETECTED"
    );
}

#[test]
fn test_v107_16_rtl_board_tops_free_of_boolean_tautology() {
    let ice = std::fs::read_to_string("rtl_silicon/hpqc_icebreaker_board_top.v").unwrap();
    let xil = std::fs::read_to_string("rtl_silicon/hpqc_xilinx_board_top.v").unwrap();
    assert!(!ice.contains("^comms_tx_data ^ ~^comms_tx_data"));
    assert!(!xil.contains("^comms_tx_data ^ ~^comms_tx_data"));
}
