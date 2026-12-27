use h_pqc_transport::{
    handshake::HybridNodeIdentity,
    sovereign_c2_plane::{ControlPrivilegeSilo, SovereignC2Controller},
};
use hpqc_core::{
    active_countermeasure::{verify_triple_algebraic_quorum_or_poison, GlitchCountermeasureVerdict},
    async_rekey_pool::BoundedRekeyScheduler,
    cycle_pacer::ThermalVoltageGuard,
    tme_ram_encryption::TmeMemoryController,
    ultra_frame_l2::{UltraFrameL2Transceiver, ULTRA_MAX_WIRE_LEN},
};
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn omega_01_concurrent_four_vector_chaos_torture_harness() {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let blocked_flood = Arc::new(AtomicUsize::new(0));
    let blocked_jitter = Arc::new(AtomicUsize::new(0));
    let blocked_glitch = Arc::new(AtomicUsize::new(0));
    let blocked_state = Arc::new(AtomicUsize::new(0));

    // Vector 1: Inundacion de re-keying termico / DoS sobre BoundedRekeyScheduler
    let f_stop = Arc::clone(&stop_flag);
    let f_cnt = Arc::clone(&blocked_flood);
    let flood_handle = thread::spawn(move || {
        let guard = ThermalVoltageGuard::new(3000, 80);
        let mut sched = BoundedRekeyScheduler::new(10_000);
        let mut cycle = 1_000u64;
        while !f_stop.load(Ordering::Acquire) {
            let _ = sched.prefill_idle_slot(&guard, 3300, 45, [0x77u8; 32]);
            let _ = sched.consume_precomputed_rekey(cycle);
            if sched.consume_precomputed_rekey(cycle + 1).is_err() {
                f_cnt.fetch_add(1, Ordering::Relaxed);
            }
            cycle += 10_005;
        }
    });

    // Vector 2: Jitter temporal + desordenamiento + repeticion sobre Nexus-L2-UltraFrame
    let j_stop = Arc::clone(&stop_flag);
    let j_cnt = Arc::clone(&blocked_jitter);
    let jitter_handle = thread::spawn(move || {
        let rng = SystemRandom::new();
        let mut tx = UltraFrameL2Transceiver::new([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        let mut rx = UltraFrameL2Transceiver::new([0x11u8; 32], [0x33u8; 32], [0x22u8; 32]);
        let mut wire = [0u8; ULTRA_MAX_WIRE_LEN];
        let mut ent = [0u8; 32];

        while !j_stop.load(Ordering::Acquire) {
            let _ = rng.fill(&mut ent);
            let jitter_us = (ent[0] as u64 % 80) + 1;
            thread::sleep(Duration::from_micros(jitter_us));

            if let Ok(len) = tx.seal_ultra_frame(50, b"TELEMETRIA_CHAOS", &ent, &mut wire) {
                let mut pkt = wire[..len].to_vec();
                assert_eq!(rx.open_ultra_frame(50, &mut pkt).unwrap(), b"TELEMETRIA_CHAOS");
                // Re-inyectar inmediatamente el mismo paquete (Replay) -> debe fallar siempre
                let mut replay = wire[..len].to_vec();
                if rx.open_ultra_frame(50, &mut replay).is_err() {
                    j_cnt.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    // Vector 3: Inyeccion de fallos (EMFI / Voltage Glitch) en TME RAM + Quorum Algebraico
    let g_stop = Arc::clone(&stop_flag);
    let g_cnt = Arc::clone(&blocked_glitch);
    let glitch_handle = thread::spawn(move || {
        let tme = TmeMemoryController::new([0x99u8; 32]);
        let mut idx = 0usize;
        while !g_stop.load(Ordering::Acquire) {
            let mut line = tme.store_authenticated_to_ram(0xFFFF_1000, &[0xABu8; 32]);
            line.ciphertext[idx % 32] ^= 0x01;
            assert!(tme.load_authenticated_from_ram(0xFFFF_1000, &line).is_err());

            let mut secret = [0x5Au8; 32];
            if matches!(
                verify_triple_algebraic_quorum_or_poison(&mut secret, true, true, true, true),
                GlitchCountermeasureVerdict::GlitchDetectedHoneytokenDeployed(_)
            ) {
                assert_eq!(secret, [0x00u8; 32]);
                g_cnt.fetch_add(1, Ordering::Relaxed);
            }
            idx = idx.wrapping_add(1);
            thread::sleep(Duration::from_millis(5));
        }
    });

    // Vector 4: Transiciones ilegales de estado en Capa C2 de 4 Silos (bypass de 2P-Auth)
    let s_stop = Arc::clone(&stop_flag);
    let s_cnt = Arc::clone(&blocked_state);
    let logic_handle = thread::spawn(move || {
        let hq = HybridNodeIdentity::generate();
        let op = HybridNodeIdentity::generate();
        let mut c2 = SovereignC2Controller::new(
            hq.ed25519_pk_bytes.clone(),
            hq.mldsa_pk_bytes.clone(),
            op.ed25519_pk_bytes.clone(),
            op.mldsa_pk_bytes.clone(),
        );
        let mut seq = 1u64;
        while !s_stop.load(Ordering::Acquire) {
            // Intentar ejecutar Silo 4 Critico saltando la fase 1 (PREPARE) -> debe rechazarse siempre
            if c2
                .execute_privileged_command(
                    ControlPrivilegeSilo::CriticalActuation,
                    seq,
                    b"BYPASS_2PAUTH",
                    &[0xEEu8; 32],
                    &op.sign_transcript(b"FAKE"),
                    None,
                )
                .is_err()
            {
                s_cnt.fetch_add(1, Ordering::Relaxed);
            }
            seq += 1;
            thread::sleep(Duration::from_millis(5));
        }
    });

    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(300) {
        thread::sleep(Duration::from_millis(20));
    }
    stop_flag.store(true, Ordering::Release);

    flood_handle.join().unwrap();
    jitter_handle.join().unwrap();
    glitch_handle.join().unwrap();
    logic_handle.join().unwrap();

    assert!(blocked_flood.load(Ordering::Relaxed) > 0);
    assert!(blocked_jitter.load(Ordering::Relaxed) > 0);
    assert!(blocked_glitch.load(Ordering::Relaxed) > 0);
    assert!(blocked_state.load(Ordering::Relaxed) > 0);
}
