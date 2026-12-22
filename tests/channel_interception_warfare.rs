use h_pqc_transport::{
    handshake::{HybridInitiatorSession, HybridNodeIdentity, HybridResponderSession},
    mesh_router::{MeshAction, TacticalMeshRouter},
    obfuscator::WireObfuscator,
    shield::AeadEngine,
    tactical_bridge::RedBlackCrossDomainGuard,
    transport::WIRE_MTU,
};
use ring::digest::{digest, SHA384};
use zeroize::Zeroizing;

fn establish_live_mission_channel() -> (AeadEngine, AeadEngine, WireObfuscator, WireObfuscator) {
    let init = HybridInitiatorSession::initiate();
    let (resp_x_pk, kem_ct, ss_c, ss_p) =
        HybridResponderSession::respond(&init.x25519_pk_bytes, &init.mlkem_pk_bytes).unwrap();
    let transcript = [0x5Au8; 48];
    let (tx_a, rx_a) = init.finalize(&resp_x_pk, &kem_ct, &transcript).unwrap();
    let (tx_b, rx_b) = HybridResponderSession::finalize_keys(&ss_c, &ss_p, &transcript).unwrap();

    let engine_tx = AeadEngine::initialize(Zeroizing::new(tx_a.to_vec()), Zeroizing::new(rx_a.to_vec()));
    let engine_rx = AeadEngine::initialize(Zeroizing::new(tx_b.to_vec()), Zeroizing::new(rx_b.to_vec()));
    let obf_tx = WireObfuscator::new([0x77u8; 32]);
    let obf_rx = WireObfuscator::new([0x77u8; 32]);
    (engine_tx, engine_rx, obf_tx, obf_rx)
}

#[test]
fn intercept_01_live_mission_stream_vs_silence_ks_indistinguishability() {
    let (mut tx_live, _, obf_live, _) = establish_live_mission_channel();
    let (mut tx_idle, _, obf_idle, _) = establish_live_mission_channel();
    let mut cdf_live = [0u64; 256];
    let mut cdf_idle = [0u64; 256];
    let frames = 2_000usize;

    for i in 0..frames {
        let live_payload = format!("LIVE_UAV_FEED|FRAME:{:05}|TARGET:ALPHA", i);
        let sealed_live = tx_live.seal_frame(live_payload.as_bytes()).unwrap();
        let mut cell_live = [0u8; 992];
        cell_live.get_mut(..sealed_live.len()).unwrap().copy_from_slice(&sealed_live);
        let wire_live = obf_live.cloak_packet(&cell_live).unwrap();
        for &b in &wire_live { cdf_live[b as usize] += 1; }

        let sealed_idle = tx_idle.seal_frame(&[]).unwrap();
        let mut cell_idle = [0u8; 992];
        cell_idle.get_mut(..sealed_idle.len()).unwrap().copy_from_slice(&sealed_idle);
        let wire_idle = obf_idle.cloak_packet(&cell_idle).unwrap();
        for &b in &wire_idle { cdf_idle[b as usize] += 1; }
    }

    let total_bytes = (frames * WIRE_MTU) as f64;
    let mut acc_live = 0.0;
    let mut acc_idle = 0.0;
    let mut max_ks_diff = 0.0f64;
    for b in 0..256 {
        acc_live += cdf_live[b] as f64 / total_bytes;
        acc_idle += cdf_idle[b] as f64 / total_bytes;
        let diff = (acc_live - acc_idle).abs();
        if diff > max_ks_diff { max_ks_diff = diff; }
    }
    assert!(!(max_ks_diff >= 0.01), "FUGA SIGINT: KS-diff = {:.5}", max_ks_diff);
}

#[test]
fn intercept_02_evil_mesh_relay_compromise_zero_data_leak_and_replay_block() {
    let (mut patrol_tx, mut hq_rx, obf_patrol, obf_hq) = establish_live_mission_channel();
    let hq_id = HybridNodeIdentity::generate();
    let evil_relay_id = HybridNodeIdentity::generate();
    let mesh_key = [0x7Au8; 32];

    let mut compromised_relay = TacticalMeshRouter::new_with_mesh_key(evil_relay_id.node_id(), mesh_key);
    compromised_relay.add_route(hq_id.node_id(), "10.0.0.1:19443".parse().unwrap());
    let mut hq_mesh = TacticalMeshRouter::new_with_mesh_key(hq_id.node_id(), mesh_key);

    let secret_marker = b"PLAN_OPERACION_CONDOR_COORDENADAS_991122";
    let sealed_aead = patrol_tx.seal_frame(secret_marker).unwrap();
    let mesh_cell = TacticalMeshRouter::wrap_for_mesh_authenticated(&mesh_key, [0xABu8; 16], hq_id.node_id(), &sealed_aead).unwrap();
    let wire_1024 = obf_patrol.cloak_packet(&mesh_cell).unwrap();
    assert!(!wire_1024.windows(secret_marker.len()).any(|w| w == secret_marker));

    let uncloaked_at_relay = obf_hq.uncloak_packet(&wire_1024).unwrap();
    let MeshAction::ForwardTo { cell_992: forwarded, .. } = compromised_relay.process_incoming_cell(&uncloaked_at_relay) else {
        panic!("El rele debia reenviar la celda");
    };
    assert!(matches!(compromised_relay.process_incoming_cell(&uncloaked_at_relay), MeshAction::Drop));

    if let MeshAction::DeliverLocal(extracted) = hq_mesh.process_incoming_cell(&forwarded) {
        assert_eq!(&*hq_rx.open_frame(extracted.get(..sealed_aead.len()).unwrap()).unwrap(), secret_marker);
    } else {
        panic!("El HQ debia entregar localmente");
    }
}

#[test]
fn intercept_03_red_black_bridge_blocks_unencrypted_exfiltration() {
    let bridge_auth = HybridNodeIdentity::generate();
    let mut red_sender = AeadEngine::initialize(Zeroizing::new(vec![0x11u8; 32]), Zeroizing::new(vec![0x22u8; 32]));
    let red_bridge_rx = AeadEngine::initialize(Zeroizing::new(vec![0x22u8; 32]), Zeroizing::new(vec![0x11u8; 32]));
    let black_engine = AeadEngine::initialize(Zeroizing::new(vec![0x33u8; 32]), Zeroizing::new(vec![0x44u8; 32]));
    let sealed_red_frame = red_sender.seal_frame(b"ARCHIVO_CLASIFICADO_ROJO").unwrap();

    let mut guard = RedBlackCrossDomainGuard::new(
        red_bridge_rx, black_engine, bridge_auth.ed25519_pk_bytes.clone(), bridge_auth.mldsa_pk_bytes.clone(),
    );
    assert!(guard.relay_red_to_black(b"TEXTO_CLARO_SIN_CIFRAR_FUGA", &bridge_auth).is_err());
    let black_packet = guard.relay_red_to_black(&sealed_red_frame, &bridge_auth).unwrap();
    assert!(!black_packet.windows(b"ARCHIVO_CLASIFICADO_ROJO".len()).any(|w| w == b"ARCHIVO_CLASIFICADO_ROJO"));
}

#[test]
fn intercept_04_classified_file_stream_mitm_chunk_injection_and_hijack() {
    let (mut tx, mut rx, _, _) = establish_live_mission_channel();
    let file_chunks: [&[u8]; 3] = [b"BLOQUE_01_MAPA", b"BLOQUE_02_CLAVES", b"BLOQUE_03_CIERRE"];

    let mut prev_hash = [0u8; 48];
    let mut sealed_stream = Vec::new();
    for (idx, chunk) in file_chunks.iter().enumerate() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&(idx as u32).to_be_bytes());
        frame.extend_from_slice(&prev_hash);
        frame.extend_from_slice(chunk);
        prev_hash.copy_from_slice(digest(&SHA384, &frame).as_ref());
        sealed_stream.push(tx.seal_frame(&frame).unwrap());
    }

    let mut forged_pkt = sealed_stream[1].clone();
    *forged_pkt.get_mut(20).unwrap() ^= 0xFF;
    assert!(rx.open_frame(&forged_pkt).is_err());

    let mut verify_prev = [0u8; 48];
    let mut reconstructed = Vec::new();
    for (expected_idx, pkt) in sealed_stream.iter().enumerate() {
        let plain = rx.open_frame(pkt).unwrap();
        let idx = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
        assert_eq!(idx, expected_idx);
        assert_eq!(plain.get(4..52).unwrap(), &verify_prev);
        verify_prev.copy_from_slice(digest(&SHA384, &plain).as_ref());
        reconstructed.extend_from_slice(plain.get(52..).unwrap());
    }
    assert_eq!(reconstructed, b"BLOQUE_01_MAPABLOQUE_02_CLAVESBLOQUE_03_CIERRE");
}
