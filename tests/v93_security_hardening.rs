use h_pqc_transport::{
    anti_dos_guard::{BoundedPeerRateLimiter, LinkAdmissionFilter},
    fpga_serial_bridge::AuthenticatedFpgaBusLink,
    stateless_hash_sig::StatefulMerkleHashSigner,
    transcript_kdf::{BoundHybridSessionKeys, HandshakeTranscript},
};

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
fn test_v93_2_transcript_binding_and_key_confirmation_anti_downgrade() {
    let ss_mlkem = [0x11u8; 32];
    let ss_x25519 = [0x22u8; 32];
    let merkle_root = [0x99u8; 48];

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

    let mac_c2s = keys_init.compute_initiator_confirm_mac();
    assert!(keys_resp.verify_initiator_confirm_mac(&mac_c2s));

    let mac_s2c = keys_resp.compute_responder_confirm_mac();
    assert!(keys_init.verify_responder_confirm_mac(&mac_s2c));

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

    let (op1, pay1) = fpga.open_fpga_to_host_frame(&frame1).unwrap();
    assert_eq!(op1, 0x01);
    assert_eq!(pay1, b"PROVISION_KEY_MATERIAL");

    assert_eq!(
        fpga.open_fpga_to_host_frame(&frame1),
        Err("ERR_FPGA_BUS_REPLAY_OR_ROLLBACK")
    );

    let mut tampered = frame2.clone();
    tampered[15] ^= 0x01;
    assert_eq!(
        fpga.open_fpga_to_host_frame(&tampered),
        Err("ERR_FPGA_BUS_MAC_AUTH_FAILED")
    );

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

    let mut bad_tag = valid_tag;
    bad_tag[0] ^= 0xFF;
    assert!(!filter.should_admit_packet(101, 5, payload, &bad_tag));
    assert!(!filter.should_admit_packet(102, 5, payload, &valid_tag));

    let mut limiter = BoundedPeerRateLimiter::new(2);
    assert!(limiter.check_and_record(101, 1).is_ok());
    assert!(limiter.check_and_record(101, 1).is_ok());
    assert_eq!(
        limiter.check_and_record(101, 1),
        Err("ERR_DOS_PEER_RATE_LIMIT_EXCEEDED")
    );

    assert!(limiter.check_and_record(101, 2).is_ok());
}
#[test]
fn test_v98_5_token_bucket_anti_boundary_burst_and_monotonic_time_warp() {
    use h_pqc_transport::anti_dos_guard::TokenBucketPeerLimiter;

    let mut tb = TokenBucketPeerLimiter::new(3, 1);

    assert!(tb.try_consume_strict_monotonic(7, 10).is_ok());
    assert!(tb.try_consume_strict_monotonic(7, 10).is_ok());
    assert!(tb.try_consume_strict_monotonic(7, 10).is_ok());
    assert_eq!(
        tb.try_consume_strict_monotonic(7, 10),
        Err("ERR_DOS_PEER_RATE_LIMIT_EXCEEDED")
    );

    assert!(tb.try_consume_strict_monotonic(7, 11).is_ok());
    assert_eq!(
        tb.try_consume_strict_monotonic(7, 11),
        Err("ERR_DOS_PEER_RATE_LIMIT_EXCEEDED")
    );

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
    tag2_noise[0] ^= 0xFF;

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
    assert!(fsm.contains("root_key_configured"));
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

#[test]
fn test_v118_17_sram_puf_hardware_root_derives_hybrid_identity_with_zero_flash_keys() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use hpqc_core::sram_puf_rot::{SramPufHardwareRoot, PUF_KEY_BYTES, PUF_RAW_BYTES};

    let mut poweron_sram = [0u8; PUF_RAW_BYTES];
    for (i, b) in poweron_sram.iter_mut().enumerate() {
        *b = ((i as u8).wrapping_mul(41) ^ 0x3C).wrapping_add(11);
    }
    let mut factory_rng = [0x8Fu8; PUF_KEY_BYTES];

    let (puf_boot1, helper) =
        SramPufHardwareRoot::enroll_sram_puf(&poweron_sram, &mut factory_rng).unwrap();
    let id_boot1 =
        HybridNodeIdentity::derive_from_sram_puf(&puf_boot1, b"SAT-LEO-MISSION-01").unwrap();

    // Segundo encendido con ruido termico en SRAM -> reconstruye exactamente la misma clave Ed25519
    let mut noisy_sram = poweron_sram;
    for b in noisy_sram.iter_mut() {
        *b ^= 0x02;
    }
    let puf_boot2 =
        SramPufHardwareRoot::reconstruct_from_noisy_sram(&noisy_sram, &helper).unwrap();
    let id_boot2 =
        HybridNodeIdentity::derive_from_sram_puf(&puf_boot2, b"SAT-LEO-MISSION-01").unwrap();

    assert_eq!(id_boot1.ed25519_pk_bytes, id_boot2.ed25519_pk_bytes);

    let sig = id_boot2.sign_transcript(b"HANDSHAKE_HARDWARE_BOUND_V118");
    assert!(HybridNodeIdentity::verify_transcript(
        &id_boot2.ed25519_pk_bytes,
        &id_boot2.mldsa_pk_bytes,
        b"HANDSHAKE_HARDWARE_BOUND_V118",
        &sig
    ));
}

#[test]
fn test_v119_18_sovereign_c2_four_silos_two_phase_auth_and_platform_failsafe() {
    use h_pqc_transport::handshake::HybridNodeIdentity;
    use h_pqc_transport::sovereign_c2_plane::{
        BidirectionalC2Heartbeat, ControlPrivilegeSilo, PlatformFailSafeAction, PlatformType,
        SovereignC2Controller,
    };

    let hq = HybridNodeIdentity::generate();
    let op = HybridNodeIdentity::generate();
    let mut c2 = SovereignC2Controller::new(
        hq.ed25519_pk_bytes.clone(),
        hq.mldsa_pk_bytes.clone(),
        op.ed25519_pk_bytes.clone(),
        op.mldsa_pk_bytes.clone(),
    );

    // Silo 1 (Telemetria): lectura rapida sin firma pesada
    assert_eq!(
        c2.execute_standard_silo(ControlPrivilegeSilo::TelemetryReadOnly, 1, b"TEMP=24C", None)
            .unwrap(),
        b"TEMP=24C"
    );

    // Silo 2 (Navegacion): exige firma hibrida del operador; rechaza ejecucion directa en Silo 4
    let nav_payload = b"RUMBO_ORBITAL_270";
    let nav_tx = SovereignC2Controller::build_single_step_transcript(
        ControlPrivilegeSilo::NavigationGuidance,
        2,
        nav_payload,
    );
    let nav_sig = op.sign_transcript(&nav_tx);
    assert_eq!(
        c2.execute_standard_silo(
            ControlPrivilegeSilo::CriticalActuation,
            2,
            nav_payload,
            Some(&nav_sig)
        )
        .unwrap_err(),
        "ERR_C2_PRIVILEGED_SILO_REQUIRES_2P_AUTH"
    );
    assert_eq!(
        c2.execute_standard_silo(
            ControlPrivilegeSilo::NavigationGuidance,
            2,
            nav_payload,
            Some(&nav_sig)
        )
        .unwrap(),
        nav_payload
    );

    // Silo 4 (Actuacion Critica): exige 2P-Auth + Sello Dual (Mando Central + Operador Local)
    let crit_payload = b"DESPLIEGUE_PANEL_SOLAR_PRIMARIO";
    let mut prep_tx = Vec::new();
    prep_tx.extend_from_slice(b"HPQC-2P-AUTH-PREPARE::");
    prep_tx.extend_from_slice(ControlPrivilegeSilo::CriticalActuation.domain_label());
    prep_tx.extend_from_slice(&3u64.to_be_bytes());
    prep_tx.extend_from_slice(crit_payload);
    let prep_sig = op.sign_transcript(&prep_tx);

    let token = c2
        .prepare_privileged_command(
            ControlPrivilegeSilo::CriticalActuation,
            3,
            crit_payload,
            &prep_sig,
        )
        .unwrap();

    let exec_tx = SovereignC2Controller::build_two_phase_execute_transcript(
        ControlPrivilegeSilo::CriticalActuation,
        3,
        &token,
        crit_payload,
    );
    let op_exec_sig = op.sign_transcript(&exec_tx);
    let hq_exec_sig = hq.sign_transcript(&exec_tx);

    assert_eq!(
        c2.execute_privileged_command(
            ControlPrivilegeSilo::CriticalActuation,
            3,
            crit_payload,
            &token,
            &op_exec_sig,
            Some(&hq_exec_sig)
        )
        .unwrap(),
        crit_payload
    );

    // Heartbeat Desafio-Respuesta + Fail-Safe por Plataforma (Satelite -> Solar Safe Mode)
    let hb_key = [0x66u8; 32];
    let mut hb = BidirectionalC2Heartbeat::new(hb_key, PlatformType::OrbitalSatellite);
    let chal = hb.issue_server_challenge().unwrap();
    let resp = BidirectionalC2Heartbeat::compute_node_response(&hb_key, &chal, 1);
    assert!(hb.verify_node_heartbeat(1, &resp).is_ok());

    assert_eq!(hb.register_missed_heartbeat(), PlatformFailSafeAction::NominalOperation);
    assert_eq!(hb.register_missed_heartbeat(), PlatformFailSafeAction::NominalOperation);
    assert_eq!(
        hb.register_missed_heartbeat(),
        PlatformFailSafeAction::SatelliteSolarSafeModeHold
    );
}

#[test]
fn test_v122_19_raw_rf_layer2_transceiver_zero_tcpip_fhss_and_silent_fec() {
    use h_pqc_transport::rf_modem_transceiver::RawRfLayer2Transceiver;

    let transec = [0x44u8; 32];
    let k_a2b = [0x11u8; 32];
    let k_b2a = [0x22u8; 32];

    // Banda ISM 915 MHz (915,000 kHz, 128 canales ortogonales)
    let mut node_a =
        RawRfLayer2Transceiver::open_rf_link("sim-rf-a", transec, k_a2b, k_b2a, 915_000, 128)
            .unwrap();
    let mut node_b =
        RawRfLayer2Transceiver::open_rf_link("sim-rf-b", transec, k_b2a, k_a2b, 915_000, 128)
            .unwrap();

    // 1. Transmision punto a punto sin IP en ranura FHSS 42
    let (freq_tx, wire_len) = node_a
        .transmit_ultra_l2_frame(Some(42), b"TELEMETRIA_CAPA2_RADIO_CRUDA_SIN_IP")
        .unwrap();
    assert!((80..=528).contains(&wire_len));
    assert_eq!(node_a.transfer_simulated_air_to(&mut node_b), 1);

    let (freq_rx, recovered) = node_b.receive_ultra_l2_frame(Some(42)).unwrap();
    assert_eq!(freq_tx, freq_rx);
    assert_eq!(&*recovered, b"TELEMETRIA_CAPA2_RADIO_CRUDA_SIN_IP");

    // 2. Rafaga EMCON silenciosa 2-de-4 (4 tramas emitidas sin NACK)
    node_a
        .transmit_emcon_silent_fec_burst(Some(43), b"ORDEN_EMCON_SILENCIOSA_OK!")
        .unwrap();
    assert_eq!(node_a.transfer_simulated_air_to(&mut node_b), 4);
}

#[test]
fn test_v123_20_lpi_multiband_guardian_evades_jamming_and_holds_emcon_under_total_saturation() {
    use h_pqc_transport::blackout_dtn_buffer::BlackoutDtnVault;
    use h_pqc_transport::lpi_multiband_guardian::{
        BandTelemetrySample, MultiBandLpiGuardian, PhysicalMediumBand,
    };

    let mut guardian = MultiBandLpiGuardian::new([0x88u8; 32]);
    let mut dtn = BlackoutDtnVault::new().unwrap();

    // Escenario 1: Banda 915 MHz bajo jamming severo (-60 dBm, 80% perdida); Banda 433 MHz limpia con buen SNR
    let telemetry_partial_jam = [
        BandTelemetrySample {
            band: PhysicalMediumBand::Ism915MhzChirpSpread,
            noise_floor_dbm: -60,
            packet_loss_pct: 80,
            observed_snr_db: -5,
        },
        BandTelemetrySample {
            band: PhysicalMediumBand::Uhf433MhzLongRange,
            noise_floor_dbm: -118,
            packet_loss_pct: 2,
            observed_snr_db: 20,
        },
    ];

    let dir1 = guardian
        .select_stealth_channel_or_emcon_hold(
            10,
            &telemetry_partial_jam,
            200,
            b"ORDEN_LPI_SIGILOSA",
            &mut dtn,
        )
        .unwrap();
    assert_eq!(dir1.selected_band, PhysicalMediumBand::Uhf433MhzLongRange);
    assert_eq!(dir1.tx_power_mw, 1); // Potencia minima LPI (1 mW)
    assert!(!dir1.emcon_hold_in_dtn);

    // Escenario 2: Saturacion total en todas las bandas -> silencio absoluto (0 mW) + cola DTN
    let telemetry_total_blackout = [
        BandTelemetrySample {
            band: PhysicalMediumBand::Ism915MhzChirpSpread,
            noise_floor_dbm: -50,
            packet_loss_pct: 95,
            observed_snr_db: -12,
        },
        BandTelemetrySample {
            band: PhysicalMediumBand::Uhf433MhzLongRange,
            noise_floor_dbm: -55,
            packet_loss_pct: 90,
            observed_snr_db: -10,
        },
    ];

    let dir2 = guardian
        .select_stealth_channel_or_emcon_hold(
            11,
            &telemetry_total_blackout,
            255,
            b"TELEMETRIA_RESGUARDADA_EN_APAGON",
            &mut dtn,
        )
        .unwrap();
    assert_eq!(dir2.tx_power_mw, 0);
    assert!(dir2.emcon_hold_in_dtn);
    assert_eq!(dtn.pending_count(), 1);
}

#[test]
fn test_v124_21_offgrid_survival_governor_operates_without_mains_electricity() {
    use h_pqc_transport::lpi_multiband_guardian::PhysicalMediumBand;
    use h_pqc_transport::survival_power_grid::{
        EnergyAutonomyTier, OffGridSurvivalGovernor, PowerSourceTelemetry,
    };

    let mut gov = OffGridSurvivalGovernor::new();

    // 1. Apagón de red eléctrica: batería al 12%, sin sol de noche -> Hibernación profunda con ráfaga cada 5 min
    let night_blackout = PowerSourceTelemetry {
        battery_soc_pct: 12,
        solar_harvest_mw: 0,
        hand_crank_or_thermo_mw: 0,
        ambient_temp_c: 5,
    };
    let s1 = gov.evaluate_autonomy_schedule(&night_blackout);
    assert_eq!(s1.tier, EnergyAutonomyTier::DeepSleepBeaconBurst);
    assert_eq!(s1.preferred_band, PhysicalMediumBand::Uhf433MhzLongRange);
    assert_eq!(s1.wake_interval_secs, 300);
    assert!(!s1.allow_heavy_pqc_rekey);

    // 2. Operador acciona dinamo manual o panel solar amanece (600 mW) -> recupera operación táctica/nominal
    let crank_recovery = PowerSourceTelemetry {
        battery_soc_pct: 12,
        solar_harvest_mw: 0,
        hand_crank_or_thermo_mw: 600,
        ambient_temp_c: 8,
    };
    let s2 = gov.evaluate_autonomy_schedule(&crank_recovery);
    assert_eq!(s2.tier, EnergyAutonomyTier::NominalSolarActive);
    assert!(s2.allow_heavy_pqc_rekey);

    // 3. Batería agotada (< 5%) sin generación externa -> purga volátil antes del apagón total
    let critical_empty = PowerSourceTelemetry {
        battery_soc_pct: 3,
        solar_harvest_mw: 0,
        hand_crank_or_thermo_mw: 0,
        ambient_temp_c: 0,
    };
    let s3 = gov.evaluate_autonomy_schedule(&critical_empty);
    assert_eq!(s3.tier, EnergyAutonomyTier::CriticalPreBlackoutVault);
    assert!(s3.flush_and_zeroize_ram_now);
}
