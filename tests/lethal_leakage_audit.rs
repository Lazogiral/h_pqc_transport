use h_pqc_transport::{
    anti_rollback_store::AntiRollbackStore,
    handshake::{HybridInitiatorSession, HybridResponderSession},
    obfuscator::WireObfuscator,
    shield::AeadEngine,
    };
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use zeroize::Zeroizing;

#[test]
fn lethal_01_live_proc_self_mem_ram_scraping_after_wipe() {
    // 1. Generar identidad post-cuantica y secreto unico reconocible en RAM
    let canary_secret = b"ULTRA_SECRET_SATELLITE_KEY_99887766554433221100_ZULU";
    let mut tx_key = Zeroizing::new(vec![0u8; 64]);
    tx_key[..canary_secret.len()].copy_from_slice(canary_secret);
    let rx_key = Zeroizing::new(vec![0x5Au8; 64]);

    let mut engine = AeadEngine::initialize(tx_key, rx_key);
    let sealed = engine.seal_frame(b"PAYLOAD_CLASIFICADO_NIVEL_OMEGA").unwrap();
    assert_eq!(sealed.len(), 8 + 31 + 16);

    // 2. Destruir el motor criptografico (Drop -> write_volatile zeroize)
    drop(engine);

    // 3. Escanear regiones privadas legibles de /proc/self/mem buscando fugas residuales
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut mem_file = File::open("/proc/self/mem").unwrap();
    let mut leaked_hits = 0usize;

    for line in maps.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 || !parts[1].starts_with("rw") {
            continue;
        }
        // Solo regiones anonimas del heap/stack (sin nombre de archivo mapeado)
        if parts.len() >= 6 && parts[5].starts_with('/') {
            continue;
        }
        let range: Vec<&str> = parts[0].split('-').collect();
        let start = u64::from_str_radix(range[0], 16).unwrap_or(0);
        let end = u64::from_str_radix(range[1], 16).unwrap_or(0);
        let size = end.saturating_sub(start) as usize;
        if size == 0 || size > 32 * 1024 * 1024 {
            continue;
        }
        if mem_file.seek(SeekFrom::Start(start)).is_ok() {
            let mut buf = vec![0u8; size];
            if mem_file.read_exact(&mut buf).is_ok() {
                if buf.windows(canary_secret.len()).any(|w| w == canary_secret) {
                    leaked_hits += 1;
                }
            }
        }
    }
    assert_eq!(leaked_hits, 0, "FUGA CRITICA EN RAM: Se encontro material secreto residual tras drop()");
}

#[test]
fn lethal_02_welch_ttest_20k_timing_side_channel_attack() {
    let k_tx = Zeroizing::new(vec![0x33u8; 32]);
    let k_rx = Zeroizing::new(vec![0x44u8; 32]);
    let mut tx = AeadEngine::initialize(k_tx.clone(), k_rx.clone());
    let mut rx = AeadEngine::initialize(k_rx, k_tx);

    let valid_pkt = tx.seal_frame(b"MENSAJE_DE_PRUEBA_TIMING").unwrap();
    let mut first_bit_bad = valid_pkt.clone();
    let tag_start = valid_pkt.len() - 16;
    first_bit_bad[tag_start] ^= 0x80; // Primer bit del tag GCM
    let mut last_bit_bad = valid_pkt.clone();
    let tag_end = valid_pkt.len() - 1;
    last_bit_bad[tag_end] ^= 0x01; // Ultimo bit del tag GCM

    let samples = 10_000usize;
    let mut times_first = Vec::with_capacity(samples);
    let mut times_last = Vec::with_capacity(samples);

    // Calentamiento de cache CPU
    for _ in 0..500 {
        let _ = rx.open_frame(&first_bit_bad);
        let _ = rx.open_frame(&last_bit_bad);
    }

    for _ in 0..samples {
        let t0 = Instant::now();
        let _ = rx.open_frame(&first_bit_bad);
        times_first.push(t0.elapsed().as_nanos() as f64);

        let t1 = Instant::now();
        let _ = rx.open_frame(&last_bit_bad);
        times_last.push(t1.elapsed().as_nanos() as f64);
    }

    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var = |v: &[f64], m: f64| v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() - 1) as f64;

    let m1 = mean(&times_first);
    let m2 = mean(&times_last);
    let v1 = var(&times_first, m1);
    let v2 = var(&times_last, m2);
    let t_stat = (m1 - m2).abs() / ((v1 / samples as f64) + (v2 / samples as f64)).sqrt();

    assert!(t_stat < 4.5, "POSIBLE FUGA DE CANAL LATERAL POR TIEMPO: Welch t-stat = {:.3}", t_stat);
}

#[test]
fn lethal_03_multithreaded_nonce_uniqueness_and_race_stress() {
    let k_tx = Zeroizing::new(vec![0x12u8; 32]);
    let k_rx = Zeroizing::new(vec![0x34u8; 32]);
    let engine = Arc::new(Mutex::new(AeadEngine::initialize(k_tx, k_rx)));
    let nonces = Arc::new(Mutex::new(HashSet::new()));

    let mut handles = Vec::new();
    for _ in 0..16 {
        let eng = engine.clone();
        let set = nonces.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..250 {
                let frame = eng.lock().unwrap().seal_frame(b"CONCURRENT_STRESS").unwrap();
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&frame[0..12]);
                assert!(set.lock().unwrap().insert(nonce), "COLISION CRITICA DE NONCE AEAD DETECTADA");
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(nonces.lock().unwrap().len(), 4000);
}

#[test]
fn lethal_04_white_noise_shannon_entropy_and_autocorrelation_5000_frames() {
    let obf = WireObfuscator::new([0x99u8; 32]);
    let zero_payload = [0u8; 992]; // Peor caso posible: 100% ceros
    let mut freq = [0u64; 256];
    let mut total_bytes = 0u64;
    let mut lag1_matches = 0u64;
    let mut prev_byte = 0u8;

    for _ in 0..5_000 {
        let wire = obf.cloak_packet(&zero_payload).unwrap();
        for &b in &wire {
            freq[b as usize] += 1;
            if total_bytes > 0 && b == prev_byte {
                lag1_matches += 1;
            }
            prev_byte = b;
            total_bytes += 1;
        }
    }

    let mut entropy = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / total_bytes as f64;
            entropy -= p * p.log2();
        }
    }
    let autocorr = lag1_matches as f64 / total_bytes as f64;
    assert!(entropy > 7.999, "ENTROPIA INSUFICIENTE PARA ANTI-DPI: {:.6} bits/byte", entropy);
    assert!((autocorr - (1.0 / 256.0)).abs() < 0.001, "SESGO DE AUTOCORRELACION DETECTADO: {:.6}", autocorr);
}

#[test]
fn lethal_05_tamper_bomb_on_anti_rollback_and_hybrid_handshake() {
    let path = "/tmp/hpqc_lethal05.state";
    let _ = std::fs::remove_file(path);
    let seed = [0xABu8; 32];
    let mut store = AntiRollbackStore::open_or_create(path, &seed).unwrap();
    store.advance_command_seq(99).unwrap();
    drop(store);

    // Corromper cada byte del archivo persistente en disco -> siempre debe fallar
    let original = std::fs::read(path).unwrap();
    for i in 0..original.len() {
        let mut mutated = original.clone();
        mutated[i] ^= 0x01;
        std::fs::write(path, &mutated).unwrap();
        assert!(AntiRollbackStore::open_or_create(path, &seed).is_err());
    }
    let _ = std::fs::remove_file(path);

    // Verificar que el handshake hibrido rechaza cualquier alteracion de 1 bit en claves publicas
    let init = HybridInitiatorSession::initiate();
    let mut bad_pq_pk = init.mlkem_pk_bytes.clone();
    bad_pq_pk[700] ^= 0x40;
    let (_, ct, sc, sp) = HybridResponderSession::respond(&init.x25519_pk_bytes, &bad_pq_pk).unwrap();
    let transcript = [0x11u8; 48];
    let (tx_a, _) = init.finalize(&[0x22u8; 32], &ct, &transcript).unwrap();
    let (_, rx_b) = HybridResponderSession::finalize_keys(&sc, &sp, &transcript).unwrap();
    assert_ne!(*tx_a, *rx_b);
}
