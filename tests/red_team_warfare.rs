use h_pqc_transport::{
    handshake::{HybridInitiatorSession, HybridNodeIdentity, HybridResponderSession},
    mesh_router::{MeshAction, TacticalMeshRouter},
    obfuscator::WireObfuscator,
    ram_sentinel::{harden_anti_debug_process, CanaryProtectedSecret},
    shield::AeadEngine,
    tactical_command::TacticalCommandEnvelope,
    transport::WIRE_MTU,
    wire_handshake::{HandshakeReplayCache, StatelessCookieManager, WireHandshake},
};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

#[test]
fn redteam_01_quantum_downgrade_and_hybrid_strip_mitm() {
    let alice = HybridNodeIdentity::generate();
    let bob = HybridNodeIdentity::generate();
    let init = HybridInitiatorSession::initiate();
    let (resp_x25519, mut mlkem_ct, _, _) =
        HybridResponderSession::respond(&init.x25519_pk_bytes, &init.mlkem_pk_bytes).unwrap();

    let transcript = HybridNodeIdentity::build_bound_transcript(
        &[0xCCu8; 32],
        &alice.ed25519_pk_bytes,
        &alice.mldsa_pk_bytes,
        &bob.ed25519_pk_bytes,
        &bob.mldsa_pk_bytes,
        &init.x25519_pk_bytes,
        &init.mlkem_pk_bytes,
        &resp_x25519,
        &mlkem_ct,
    );
    let sig_bob = bob.sign_transcript(&transcript);

    let mut stripped_sig = bob.sign_transcript(&transcript);
    stripped_sig.mldsa_sig[100] ^= 0xFF;
    assert!(!HybridNodeIdentity::verify_transcript(
        &bob.ed25519_pk_bytes,
        &bob.mldsa_pk_bytes,
        &transcript,
        &stripped_sig,
    ));

    mlkem_ct[50] ^= 0x01;
    let (ix_pk, ipq_pk) = (init.x25519_pk_bytes.clone(), init.mlkem_pk_bytes.clone());
    let (tx_a, _) = init.finalize(&resp_x25519, &mlkem_ct, &transcript).unwrap();
    let (_, rx_b) = HybridResponderSession::respond(&ix_pk, &ipq_pk)
        .and_then(|(_, _, sc, sp)| HybridResponderSession::finalize_keys(&sc, &sp, &transcript))
        .unwrap();
    assert_ne!(*tx_a, *rx_b);
    assert!(HybridNodeIdentity::verify_transcript(
        &bob.ed25519_pk_bytes,
        &bob.mldsa_pk_bytes,
        &transcript,
        &sig_bob,
    ));
}

#[tokio::test]
async fn redteam_02_live_50k_udp_ddos_flood_under_active_handshake() {
    let srv_id = Arc::new(HybridNodeIdentity::generate());
    let cli_id = HybridNodeIdentity::generate();
    let mut acl = HashSet::new();
    acl.insert(cli_id.node_id());
    let acl = Arc::new(acl);

    let transec = [0xE7u8; 32];
    let obf_srv = Arc::new(WireObfuscator::new(transec));
    let obf_cli = WireObfuscator::new(transec);
    let cookie_mgr = Arc::new(StatelessCookieManager::new());
    let replay_cache = Arc::new(HandshakeReplayCache::new());

    let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let srv_addr = srv_sock.local_addr().unwrap();

    let flood_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let flood_task = tokio::spawn(async move {
        let mut garbage = [0xAAu8; WIRE_MTU];
        for i in 0..50_000u32 {
            garbage[0..4].copy_from_slice(&i.to_be_bytes());
            let _ = flood_sock.send_to(&garbage, srv_addr).await;
        }
    });

    let srv_id_c = srv_id.clone();
    let srv_handle = tokio::spawn(async move {
        WireHandshake::accept_over_udp(&srv_sock, &srv_id_c, &cookie_mgr, &replay_cache, &acl, &obf_srv).await
    });

    tokio::time::sleep(Duration::from_millis(15)).await;
    let t0 = Instant::now();
    let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cli_aead = WireHandshake::connect_over_udp(
        &cli_sock,
        srv_addr,
        &cli_id,
        &srv_id.ed25519_pk_bytes,
        &srv_id.mldsa_pk_bytes,
        &obf_cli,
    )
    .await
    .expect("Cliente legitimo debe completar handshake bajo tormenta DDoS");

    let (_, _, mut srv_aead) = srv_handle.await.unwrap().unwrap();
    let _ = flood_task.await;
    assert!(t0.elapsed().as_secs() < 5);

    let msg = cli_aead.seal_frame(b"COMANDO_CRITICO_BAJO_ATAQUE_DDOS").unwrap();
    assert_eq!(&*srv_aead.open_frame(&msg).unwrap(), b"COMANDO_CRITICO_BAJO_ATAQUE_DDOS");
}

#[test]
fn redteam_03_ratchet_dos_jump_and_massive_replay_attack() {
    let k_tx = Zeroizing::new(vec![0x77u8; 32]);
    let k_rx = Zeroizing::new(vec![0x88u8; 32]);
    let mut tx = AeadEngine::initialize(k_tx.clone(), k_rx.clone());
    let mut rx = AeadEngine::initialize(k_rx, k_tx);

    let legit0 = tx.seal_frame(b"PAQUETE_0").unwrap();
    let legit1 = tx.seal_frame(b"PAQUETE_1").unwrap();

    let mut forged_jump = legit1.clone();
    forged_jump[0..8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(rx.open_frame(&forged_jump).unwrap_err(), "ERR_REPLAY_OR_WINDOW_EXCEEDED");

    let mut tampered = legit1.clone();
    tampered[20] ^= 0x80;
    assert_eq!(rx.open_frame(&tampered).unwrap_err(), "ERR_AUTHENTICATION_TAG_MISMATCH");

    assert_eq!(&*rx.open_frame(&legit0).unwrap(), b"PAQUETE_0");
    assert_eq!(&*rx.open_frame(&legit1).unwrap(), b"PAQUETE_1");

    for _ in 0..100 {
        assert_eq!(rx.open_frame(&legit1).unwrap_err(), "ERR_REPLAY_OR_WINDOW_EXCEEDED");
    }
}

#[test]
fn redteam_04_os_memory_dump_lockdown_and_canary_breach() {
    harden_anti_debug_process().expect("Kernel debe bloquear dumpable y ptrace");
    let mut secret = CanaryProtectedSecret::new(b"CLAVE_MAESTRA_SATELITE_ORBITAL");
    assert_eq!(secret.access_secret().unwrap(), b"CLAVE_MAESTRA_SATELITE_ORBITAL");
    secret.inject_adjacent_memory_corruption_for_test();
    assert_eq!(secret.access_secret().err(), Some("ERR_MEMORY_CANARY_BREACH_WIPED"));
    assert!(secret.is_all_zeroed());
}

#[test]
fn redteam_05_mesh_routing_loop_storm_and_ttl_abuse() {
    let relay = HybridNodeIdentity::generate();
    let dest = HybridNodeIdentity::generate();
    let mesh_key = [0x8Bu8; 32];
    let mut router = TacticalMeshRouter::new_with_mesh_key(relay.node_id(), mesh_key);
    router.add_route(dest.node_id(), "10.0.0.2:9000".parse().unwrap());

    let mut cell = TacticalMeshRouter::wrap_for_mesh_authenticated(&mesh_key, [0x55u8; 16], dest.node_id(), b"DATA").unwrap();

    // TTL fuera de rango o manipulado sin MAC valido -> rechazado
    cell[1] = 255;
    assert!(matches!(router.process_incoming_cell(&cell), MeshAction::Drop));
    cell[1] = 4;
    assert!(matches!(router.process_incoming_cell(&cell), MeshAction::Drop));

    // Celda legitima con MAC intacto -> reenviada una sola vez y bloqueada en bucle
    let valid_cell = TacticalMeshRouter::wrap_for_mesh_authenticated(&mesh_key, [0x55u8; 16], dest.node_id(), b"DATA").unwrap();
    assert!(matches!(router.process_incoming_cell(&valid_cell), MeshAction::ForwardTo { .. }));

    for _ in 0..500 {
        assert!(matches!(router.process_incoming_cell(&valid_cell), MeshAction::Drop));
    }
}

#[test]
fn redteam_06_cross_mission_tactical_order_replay_attack() {
    let cmd = HybridNodeIdentity::generate();
    let order_m100 = TacticalCommandEnvelope::issue(&cmd, 100, 1, 60, b"ATACAR_OBJETIVO_NORTE");

    let mut seq_m200 = 0u64;
    assert_eq!(
        order_m100
            .verify_and_execute(&cmd.ed25519_pk_bytes, &cmd.mldsa_pk_bytes, 200, &mut seq_m200)
            .err(),
        Some("ERR_WRONG_MISSION_ID")
    );
}
