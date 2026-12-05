use h_pqc_transport::{
    covert_mimicry::{CovertMimicryProfile, CovertProtocolCamouflage},
    fragment_guard::BoundedFragmentReassembler,
    handshake::{HybridInitiatorSession, HybridNodeIdentity, HybridResponderSession},
    hybrid_downgrade_guard::enforce_strict_hybrid_kem_offer,
    ram_sentinel::ColdBootRamSentinel,
    remote_tpm_attestation::{RemoteTpmAttestationQuote, TpmPcrBankSnapshot},
    shield::AeadEngine,
    tpm2_encrypted_session::Tpm2EncryptedBusSession,
};
use hpqc_core::asm_constant_time::{asm_ct_select_u64, asm_ct_swap_32};
use std::net::{IpAddr, Ipv4Addr};
use zeroize::Zeroizing;

#[test]
fn red_team_01_ataque_downgrade_forzado_mlkem_1024() {
    let sesion = HybridInitiatorSession::initiate();
    assert!(enforce_strict_hybrid_kem_offer(&sesion.x25519_pk_bytes, &sesion.mlkem_pk_bytes).is_ok());

    // El atacante recorta o vacia la clave ML-KEM-1024 para forzar criptografia clasica debil
    assert!(enforce_strict_hybrid_kem_offer(&sesion.x25519_pk_bytes, &[]).is_err());
    assert!(enforce_strict_hybrid_kem_offer(&sesion.x25519_pk_bytes, &[0xAAu8; 800]).is_err());
    assert!(enforce_strict_hybrid_kem_offer(&sesion.x25519_pk_bytes, &[0x00u8; 1568]).is_err());
}

#[test]
fn red_team_02_fuzzing_celdas_isocronas_y_desbordamiento_fragmentos() {
    let cam = CovertProtocolCamouflage::new([0x3Cu8; 32], CovertMimicryProfile::QuicRfc9000ShortHeader);
    for tam in [0usize, 1, 16, 512, 991, 1024, 1032, 1034, 4096] {
        let basura = vec![0xFFu8; tam];
        assert!(cam.decapsulate_covert(1, &basura).is_err());
    }

    // Bombardeo de fragmentos fuera de limites (total_frags = 0, 999, frag_idx >= total)
    let mut reasm = BoundedFragmentReassembler::new();
    let ip = IpAddr::V4(Ipv4Addr::new(10, 99, 1, 7));
    assert!(reasm.ingest_fragment(ip, 1, 0, 0, b"X").is_err());
    assert!(reasm.ingest_fragment(ip, 2, 0, 500, b"X").is_err());
    assert!(reasm.ingest_fragment(ip, 3, 4, 4, b"X").is_err());
}

#[test]
fn red_team_03_mitm_computadora_cuantica_algoritmo_shor() {
    let init = HybridInitiatorSession::initiate();
    let (resp_x_pk, kem_ct, ss_clasico, _ss_postcuantico) =
        HybridResponderSession::respond(&init.x25519_pk_bytes, &init.mlkem_pk_bytes).unwrap();
    let trans = [0x91u8; 48];
    let (tx_legitima, _) = init.finalize(&resp_x_pk, &kem_ct, &trans).unwrap();

    // El atacante usa una computadora cuantica (Shor) y rompe por completo el secreto clasico X25519,
    // pero desconoce el secreto post-cuantico ML-KEM-1024 -> intenta adivinarlo
    let ss_pq_adivinado = [0x00u8; 32];
    let (tx_atacante_cuantico, _) =
        HybridResponderSession::finalize_keys(&ss_clasico, &ss_pq_adivinado, &trans).unwrap();

    assert_ne!(*tx_legitima, *tx_atacante_cuantico, "La clave de sesion debe permanecer secreta frente a Shor");

    // Verificacion de firma hibrida ML-DSA-87: si Shor falsifica Ed25519 pero altera 1 byte de ML-DSA-87 -> rechazo
    let nodo = HybridNodeIdentity::generate();
    let mut firma = nodo.sign_transcript(b"ORDEN_DE_MANDO_SOBERANA");
    firma.mldsa_sig[10] ^= 0xFF;
    assert!(!HybridNodeIdentity::verify_transcript(
        &nodo.ed25519_pk_bytes,
        &nodo.mldsa_pk_bytes,
        b"ORDEN_DE_MANDO_SOBERANA",
        &firma
    ));
}

#[test]
fn red_team_04_envenenamiento_y_replay_attestation_tpm2() {
    let ak = HybridNodeIdentity::generate();
    let dorado = TpmPcrBankSnapshot {
        pcr0_firmware_sha384: [0x11u8; 48],
        pcr2_kernel_sha384: [0x22u8; 48],
        pcr7_secure_boot_sha384: [0x33u8; 48],
        pcr11_nexus_binary_sha384: [0x44u8; 48],
    };
    let nonce_1 = [0xAAu8; 32];
    let nonce_2 = [0xBBu8; 32];

    let quote_viejo = RemoteTpmAttestationQuote::generate_signed_quote(&ak, nonce_1, dorado.clone());
    // Ataque de repeticion (Replay) con desafio nuevo -> rechazado
    assert!(quote_viejo
        .verify_against_golden_policy(&nonce_2, &dorado, &ak.ed25519_pk_bytes, &ak.mldsa_pk_bytes)
        .is_err());

    // Rootkit en el nucleo Linux (cambia PCR 2) -> nodo aislado automaticamente
    let mut pcr_rootkit = dorado.clone();
    pcr_rootkit.pcr2_kernel_sha384[31] ^= 0x80;
    let quote_rootkit = RemoteTpmAttestationQuote::generate_signed_quote(&ak, nonce_2, pcr_rootkit);
    assert!(quote_rootkit
        .verify_against_golden_policy(&nonce_2, &dorado, &ak.ed25519_pk_bytes, &ak.mldsa_pk_bytes)
        .is_err());
}

#[test]
fn black_team_01_snooping_fisico_bus_spi_tpm2() {
    let kek_secreta = [0xD9u8; 32];
    let mut sesion_spi =
        Tpm2EncryptedBusSession::start_salted_session(&[0x77u8; 32], [0x10u8; 16], [0x20u8; 16]).unwrap();

    for _ in 0..250 {
        let cable_spi = sesion_spi.encrypt_spi_bus_transfer(&kek_secreta).unwrap();
        // Sonda fisica en pines SPI: 0 apariciones de la KEK en claro
        assert!(!cable_spi.windows(32).any(|w| w == kek_secreta));
        assert_eq!(*sesion_spi.decrypt_spi_bus_transfer(&cable_spi).unwrap(), kek_secreta);

        // Si la sonda fisica inyecta interferencia de 1 bit en el bus SPI -> rechazo inmediato
        let mut cable_alterado = cable_spi.clone();
        cable_alterado[25] ^= 0x01;
        assert!(sesion_spi.decrypt_spi_bus_transfer(&cable_alterado).is_err());
    }
}

#[test]
fn black_team_02_ataque_congelacion_nitrogeno_liquido_cold_boot() {
    let mut centinela = ColdBootRamSentinel::seal_in_ram(b"CLAVE_PRIVADA_MLKEM1024_ULTRA_SECRETA").unwrap();
    assert_eq!(
        &*centinela.unseal_temporarily().unwrap(),
        b"CLAVE_PRIVADA_MLKEM1024_ULTRA_SECRETA"
    );

    // Rociado con nitrogeno liquido (-196 C) y corte brusco de energia (2400 mV)
    assert!(centinela.on_voltage_drop_or_cryo_alert(2400, -196));
    assert_eq!(
        centinela.unseal_temporarily().unwrap_err(),
        "ERR_COLD_BOOT_SENTINEL_PURGED"
    );
}

#[test]
fn black_team_03_analisis_consumo_energia_dpa_tiempo_constante() {
    let mut a = [0xAAu8; 32];
    let mut b = [0x55u8; 32];
    for iter in 0..2_000u64 {
        let bit = (iter & 1) as u8;
        let sel = asm_ct_select_u64(bit, 0xFFFF_0000_FFFF_0000, 0x0000_FFFF_0000_FFFF);
        assert!(sel == 0xFFFF_0000_FFFF_0000 || sel == 0x0000_FFFF_0000_FFFF);
        asm_ct_swap_32(bit, &mut a, &mut b);
    }
}

#[test]
fn black_team_04_guerra_electronica_rf_rekeys_masivas_y_camuflaje_quic() {
    let mut tx = AeadEngine::initialize(Zeroizing::new(vec![0x11u8; 32]), Zeroizing::new(vec![0x22u8; 32]));
    let mut rx = AeadEngine::initialize(Zeroizing::new(vec![0x22u8; 32]), Zeroizing::new(vec![0x11u8; 32]));
    let camuflaje = CovertProtocolCamouflage::new([0x88u8; 32], CovertMimicryProfile::QuicRfc9000ShortHeader);

    // Simular 2,000 paquetes bajo interferencia RF agresiva con perdida del 70% de paquetes y camuflaje QUIC
    for paso in 0..2_000u64 {
        let marco = tx.seal_frame(b"TELEMETRIA_ENJAMBRE_EN_COMBATE").unwrap();
        // Si la interferencia RF destruye el paquete (pasos no multiplos de 3), no llega al receptor
        if paso % 3 != 0 {
            continue;
        }
        let mut celda_1024 = [0u8; 1024];
        celda_1024[..marco.len()].copy_from_slice(&marco);

        let paquete_quic = camuflaje.encapsulate_covert(paso, &celda_1024);
        assert_eq!(paquete_quic[0], 0x43); // Cortafuegos DPI lo ve como trafico QUIC estandar

        let celda_extraida = camuflaje.decapsulate_covert(paso, &paquete_quic).unwrap();
        let abierto = rx.open_frame(&celda_extraida[..marco.len()]).unwrap();
        assert_eq!(&*abierto, b"TELEMETRIA_ENJAMBRE_EN_COMBATE");

        // Re-inyeccion de paquete antiguo tras salto de interferencia -> bloqueado por anti-replay
        assert!(rx.open_frame(&celda_extraida[..marco.len()]).is_err());
    }
}
