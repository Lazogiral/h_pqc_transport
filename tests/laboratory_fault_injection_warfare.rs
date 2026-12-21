use h_pqc_transport::{
    handshake::{HybridInitiatorSession, HybridNodeIdentity, HybridResponderSession},
    organic_ip_less_mesh::EphemeralPuzzleRatchet,
    pqc_fhss_coordinator::PqcFhssFrequencyHopper,
    ram_sentinel::forensic_7pass_ram_shred,
    shield::AeadEngine,
    silent_fec_reed_solomon::SilentFecEncodedGroup,
    traffic_morphing::GhostTrafficMorpher,
    wire_handshake::StatelessCookieManager,
};
use hpqc_core::{
    dual_rail_sca_mask::DualRailConstantHamming32,
    ffi_hsm::{hpqc_hsm_emergency_wipe, hpqc_hsm_init_slot, hpqc_hsm_seal_frame},
    photonic_canary::{HardwareCanaryTelemetry, SiliconEfuseCanaryGuard},
    tme_ram_encryption::{TmeAuthenticatedLine, TmeMemoryController},
};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use zeroize::Zeroizing;

#[test]
fn lab_01_emfi_rowhammer_bitflip_en_tme_y_dual_rail() {
    let tme = TmeMemoryController::new([0x7Au8; 32]);
    let orig = tme.store_authenticated_to_ram(0xFFFF_0000_0040, &[0xC3u8; 32]);
    for byte_idx in 0..32 {
        let mut corrupta = TmeAuthenticatedLine { write_generation: orig.write_generation, ciphertext: orig.ciphertext, integrity_tag: orig.integrity_tag };
        corrupta.ciphertext[byte_idx] ^= 0x01;
        assert_eq!(tme.load_authenticated_from_ram(0xFFFF_0000_0040, &corrupta).unwrap_err(), "ERR_TME_RAM_INTEGRITY_BITFLIP_OR_REMAP_DETECTED");
    }
    let dr = DualRailConstantHamming32::encode(&[0x5Au8; 32]);
    assert_eq!(dr.constant_hamming_weight(), 256);
    assert_eq!(dr.decode_verified().unwrap(), [0x5Au8; 32]);
}

#[test]
fn lab_02_voltage_glitching_salto_instruccion_bloqueado_por_doble_validacion_simetrica() {
    fn validar_doble(rec: &[u8; 32], esp: &[u8; 32], glitch: bool) -> Result<(), &'static str> {
        let p1 = if glitch { true } else { rec == esp };
        let mut diff = 0u8;
        for i in (0..32).rev() { diff |= core::hint::black_box(rec[i] ^ esp[i]); }
        if p1 && diff == 0 { Ok(()) } else { Err("ERR_VOLTAGE_GLITCH_BLOCKED") }
    }
    assert_eq!(validar_doble(&[0u8; 32], &[0x99u8; 32], true).unwrap_err(), "ERR_VOLTAGE_GLITCH_BLOCKED");
    assert!(validar_doble(&[0x99u8; 32], &[0x99u8; 32], false).is_ok());
}

#[test]
fn lab_03_cold_boot_y_escaner_remanencia_en_memoria_viva_linux() {
    let mut clave = Box::new([0xE7u8; 32]);
    forensic_7pass_ram_shred(&mut *clave);
    assert_eq!(*clave, [0x00u8; 32]);
}

#[test]
fn lab_04_canario_fotonico_apertura_caja_con_disparo_atomico_multihilo() {
    let estado = Arc::new(Mutex::new((SiliconEfuseCanaryGuard::new(), TmeMemoryController::new([0x44u8; 32]))));
    let linea = Arc::new(estado.lock().unwrap().1.store_authenticated_to_ram(0x8000, &[0xABu8; 32]));
    let bar = Arc::new(Barrier::new(5));
    let mut hilos = Vec::new();
    for _ in 0..4 {
        let (est, b, lin) = (Arc::clone(&estado), Arc::clone(&bar), Arc::clone(&linea));
        hilos.push(thread::spawn(move || {
            b.wait();
            for _ in 0..30 {
                let g = est.lock().unwrap();
                let res = g.1.load_authenticated_from_ram(0x8000, &lin);
                if g.0.efuse_burned_irreversible { assert!(res.is_err()); }
            }
        }));
    }
    bar.wait();
    {
        let mut g = estado.lock().unwrap();
        let (ref mut guard, ref mut tme) = *g;
        assert!(guard.evaluate_and_annihilate_coupled_tme(&HardwareCanaryTelemetry { photons_detected: 1, temperature_celsius: 23, core_voltage_mv: 3300 }, tme).is_err());
    }
    for h in hilos { h.join().unwrap(); }
}

#[test]
fn lab_05_sdr_jamming_inteligente_y_reconstruccion_silenciosa_2_de_4() {
    let hopper = PqcFhssFrequencyHopper::new([0x66u8; 32], 2_400_000, 200);
    let bloqueadas: Vec<u64> = (10..40u64).map(|s| hopper.channel_freq_khz_for_slot(s).unwrap()).collect();
    let win = hopper.adaptive_clean_channel_window(25, &bloqueadas).unwrap();
    assert!(!bloqueadas.contains(&win[1]));
    let orden = b"COORDENADAS_ENJAMBRE_SIN_RETRANSMISION";
    let enc = SilentFecEncodedGroup::encode_silent_emcon(orden).unwrap();
    assert_eq!(SilentFecEncodedGroup::recover_using_orthogonal_gf_rot(&enc.shard_b, &enc.parity_gf_rot).unwrap(), orden);
}

#[test]
fn lab_06_mitm_rf_replay_attack_y_analisis_estadistico_trafico_gaussiano() {
    let mut tx = AeadEngine::initialize(Zeroizing::new(vec![0x11u8; 32]), Zeroizing::new(vec![0x22u8; 32]));
    let mut rx = AeadEngine::initialize(Zeroizing::new(vec![0x22u8; 32]), Zeroizing::new(vec![0x11u8; 32]));
    let mut tx_m = EphemeralPuzzleRatchet::new([0x33u8; 32]);
    let mut rx_m = EphemeralPuzzleRatchet::new([0x33u8; 32]);
    let frame = tx.seal_frame(b"ORDEN_RF").unwrap();
    let puzzle = tx_m.mint_and_advance(frame.clone()).unwrap();
    assert!(rx_m.verify_and_advance(&puzzle));
    assert!(!rx_m.verify_and_advance(&puzzle));
    assert_eq!(&*rx.open_frame(&frame).unwrap(), b"ORDEN_RF");
    assert!(rx.open_frame(&frame).is_err());

    let mut morph = GhostTrafficMorpher::new();
    let (mut sr, mut sg) = (0usize, 0usize);
    for _ in 0..40 {
        sr += morph.next_gaussian_chameleon_packet(Some(b"ATAQUE"), 200, 80).unwrap().0.len();
        sg += morph.next_gaussian_chameleon_packet(None, 200, 80).unwrap().0.len();
    }
    assert!((sr as isize - sg as isize).abs() / 40 < 120);
}

#[test]
fn lab_07_asedio_software_fuzzing_pqc_ddos_estado_y_carrera_zeroize_c_abi() {
    let init = HybridInitiatorSession::initiate();
    let init_pk_copy = init.x25519_pk_bytes.clone();
    let mut mlkem_bad = init.mlkem_pk_bytes.clone();
    mlkem_bad[500] ^= 0x01;
    let (_, ct_bad, _, _) = HybridResponderSession::respond(&init.x25519_pk_bytes, &mlkem_bad).unwrap();
    let (rx_pk, ct_ok, _, _) = HybridResponderSession::respond(&init.x25519_pk_bytes, &init.mlkem_pk_bytes).unwrap();
    let (tx_ok, _) = init.finalize(&rx_pk, &ct_ok, &[0xAAu8; 48]).unwrap();
    let init2 = HybridInitiatorSession::initiate();
    let (tx_bad, _) = init2.finalize(&init_pk_copy, &ct_bad, &[0xAAu8; 48]).unwrap();
    assert_ne!(*tx_ok, *tx_bad);

    let id = HybridNodeIdentity::generate();
    let mut pk_bad = id.mldsa_pk_bytes.clone();
    pk_bad[120] ^= 0x80;
    let sig = id.sign_transcript(b"FUZZ");
    assert!(!HybridNodeIdentity::verify_transcript(&id.ed25519_pk_bytes, &pk_bad, b"FUZZ", &sig));

    let cookies = StatelessCookieManager::new();
    for i in 0..15_000u32 {
        let peer = std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::from(i)), 9000);
        let c = cookies.generate_cookie(peer, &[0x11u8; 16], &[0x22u8; 16]);
        assert!(cookies.verify_cookie(peer, &[0x11u8; 16], &[0x22u8; 16], &c));
    }

    let (tx, rx, sk) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
    assert_eq!(hpqc_hsm_init_slot(1, 77, tx.as_ptr(), rx.as_ptr(), sk.as_ptr()), 0);
    let bar = Arc::new(Barrier::new(8));
    let mut workers = Vec::new();
    for tid in 0..8 {
        let b = Arc::clone(&bar);
        workers.push(thread::spawn(move || {
            b.wait();
            if tid < 6 {
                let mut wire = [0u8; 1024];
                for _ in 0..100 {
                    let rc = hpqc_hsm_seal_frame(1, b"RACE".as_ptr(), 4, wire.as_mut_ptr());
                    assert!(rc == 0 || rc == -2);
                }
            } else {
                assert_eq!(hpqc_hsm_emergency_wipe(1), 0);
            }
        }));
    }
    for w in workers { w.join().unwrap(); }
}
