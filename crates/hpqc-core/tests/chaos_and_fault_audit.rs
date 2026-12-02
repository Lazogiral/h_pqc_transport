use ed25519_dalek::{SigningKey, Verifier, VerifyingKey, Signature};
use hpqc_core::{
    sign_with_fault_shield, CoreSecurityError, IsolatedEnclaveCore,
    CORE_HEADER_LEN, CORE_MAX_PAYLOAD, CORE_MTU,
};

#[test]
fn chaos_01_thermal_and_voltage_bit_flip_zero_leak() {
    let tx_k = [0xA5u8; 32];
    let rx_k = [0x5Au8; 32];
    let mut sender = IsolatedEnclaveCore::new(1, tx_k, rx_k);
    let mut receiver = IsolatedEnclaveCore::new(1, rx_k, tx_k);

    let secret_msg = b"TOP_SECRET_NUCLEAR_LAUNCH_COORDINATES_9941";
    let mut wire = [0u8; CORE_MTU];
    sender.seal_static_frame(secret_msg, &mut wire).unwrap();

    // Simulamos un pico de voltaje / sobrecalentamiento que altera 1 bit en cada posible posición del paquete
    for byte_idx in 0..CORE_MTU {
        for bit in 0..8 {
            let mut corrupted = wire;
            corrupted[byte_idx] ^= 1 << bit;

            let res = receiver.open_static_frame(&mut corrupted, secret_msg.len());
            assert!(res.is_err(), "Fallo critico: bit-flip aceptado en byte {}", byte_idx);

            // Verificamos que el buffer de payload quedo purgado a 0x00 (cero filtracion)
            assert!(
                corrupted[CORE_HEADER_LEN..CORE_HEADER_LEN + CORE_MAX_PAYLOAD]
                    .iter()
                    .all(|&b| b == 0),
                "Fuga de memoria detectada tras fallo de autenticacion"
            );
        }
    }

    // El paquete original intacto sigue abriendo limpiamente
    let recovered = receiver.open_static_frame(&mut wire, secret_msg.len()).unwrap();
    assert_eq!(recovered, secret_msg);
}

#[test]
fn chaos_02_buffer_and_stack_overflow_immunity() {
    let mut enclave = IsolatedEnclaveCore::new(0, [0x11u8; 32], [0x22u8; 32]);
    let mut wire = [0u8; CORE_MTU];

    // Intento de desbordamiento con payload de 64 KB
    let huge_payload = vec![0xFFu8; 65_536];
    assert_eq!(
        enclave.seal_static_frame(&huge_payload, &mut wire),
        Err(CoreSecurityError::BufferOverflowPrevented)
    );

    // Intento de lectura fuera de limites
    assert_eq!(
        enclave.open_static_frame(&mut wire, CORE_MAX_PAYLOAD + 1),
        Err(CoreSecurityError::BufferOverflowPrevented)
    );
}

#[test]
fn chaos_03_emergency_wipe_and_tamper_lockdown() {
    let mut enclave = IsolatedEnclaveCore::new(0, [0x77u8; 32], [0x88u8; 32]);
    assert!(!enclave.is_locked());

    // Simulamos deteccion de anomalia fisica / intrusion -> borrado de emergencia
    enclave.emergency_wipe();
    assert!(enclave.is_locked());

    let mut wire = [0u8; CORE_MTU];
    assert_eq!(
        enclave.seal_static_frame(b"DATA", &mut wire),
        Err(CoreSecurityError::EnclaveLockedByTamper)
    );
    assert_eq!(
        enclave.open_static_frame(&mut wire, 4),
        Err(CoreSecurityError::EnclaveLockedByTamper)
    );
}

#[test]
fn chaos_04_bellcore_fault_shield_signature_verification() {
    let mut sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let vk: VerifyingKey = sk.verifying_key();
    let msg = b"AUTHENTICATED_COMMAND_FRAME";

    let sig_bytes = sign_with_fault_shield(&mut sk, msg).unwrap();
    let sig = Signature::from_bytes(&sig_bytes);
    assert!(vk.verify(msg, &sig).is_ok());
}

#[test]
fn chaos_05_five_thousand_hostile_fuzz_frames() {
    let mut receiver = IsolatedEnclaveCore::new(7, [0x12u8; 32], [0x34u8; 32]);
    let mut state: u64 = 0x9E3779B97F4A7C15;

    for i in 0..5_000usize {
        let mut hostile_wire = [0u8; CORE_MTU];
        for b in hostile_wire.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        // Forzamos que algunos tengan la epoca correcta para estresar el descifrado AEAD
        if i % 2 == 0 {
            hostile_wire[..4].copy_from_slice(&7u32.to_be_bytes());
        }

        let res = receiver.open_static_frame(&mut hostile_wire, 64);
        assert!(res.is_err());
        assert!(
            hostile_wire[CORE_HEADER_LEN..CORE_HEADER_LEN + CORE_MAX_PAYLOAD]
                .iter()
                .all(|&b| b == 0)
        );
    }
}

#[test]
fn chaos_06_nist_sp800_90b_trng_health_and_dual_conditioning() {
    use hpqc_core::entropy_health::{condition_dual_entropy, validate_trng_health_sp800_90b};

    // 1. Fallo fisico TRNG congelado (ataque laser/termico -> all zeros) es bloqueado al instante
    let stuck_trng = [0x00u8; 64];
    assert_eq!(validate_trng_health_sp800_90b(&stuck_trng).err(), Some("ERR_NIST_SP800_90B_RCT_TRNG_STUCK"));

    // 2. TRNG sano + entropia auxiliar -> semilla acondicionada de 32B y borrado en cero de entradas
    let mut healthy_hw = [0u8; 64];
    for i in 0..64 { healthy_hw[i] = ((i * 37 + 13) & 0xFF) as u8; }
    let mut aux = [0x5Au8; 64];
    let seed = condition_dual_entropy(&mut healthy_hw, &mut aux).unwrap();
    assert_ne!(seed, [0u8; 32]);
    assert!(healthy_hw.iter().all(|&b| b == 0x00), "Buffer TRNG debe quedar borrado en 0x00");
}

#[test]
fn chaos_07_silicon_no_std_hybrid_mlkem1024_x25519_key_exchange() {
    use hpqc_core::pqc_kem_core::{silicon_hybrid_encapsulate, SiliconHybridKemInitiator};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    let mut rng_sat = ChaCha20Rng::from_seed([0x11u8; 32]);
    let mut rng_gnd = ChaCha20Rng::from_seed([0x22u8; 32]);

    let sat_init = SiliconHybridKemInitiator::generate(&mut rng_sat);
    let (ct_bundle, ss_gnd) = silicon_hybrid_encapsulate(&mut rng_gnd, &sat_init.public_bundle).unwrap();
    let ss_sat = sat_init.decapsulate(&ct_bundle);

    assert_eq!(ss_sat, ss_gnd);
    assert_ne!(ss_sat, [0u8; 32]);
}

#[test]
fn chaos_08_dpa_ema_boolean_secret_masking_and_power_noise() {
    use hpqc_core::power_masking::MaskedSecret32;

    let secret = [0xC3u8; 32];
    let mut masked = MaskedSecret32::from_secret(&secret, &[0x5Au8; 32]);
    masked.refresh_masks(&[0x99u8; 32]);
    masked.refresh_masks(&[0x12u8; 32]);

    let recovered = masked.reconstruct_with_power_noise(&[0x77u8; 32]);
    assert_eq!(recovered, secret);
}

#[test]
fn chaos_09_arithmetic_blinding_and_faraday_enclosure_tamper_sensor() {
    use hpqc_core::power_masking::{ArithmeticBlindedSecret32, FaradayEnclosureSensor};

    let secret = [0xFEu8; 32];
    let blinded = ArithmeticBlindedSecret32::new(&secret, &[0x79u8; 32]);
    assert_eq!(blinded.unblind(), secret);

    let mut faraday = FaradayEnclosureSensor::new();
    assert!(!faraday.poll_tamper_pin(false));
    assert!(faraday.poll_tamper_pin(true));
}

#[test]
fn chaos_10_c_abi_disjoint_buffer_guard_and_generational_handles() {
    use hpqc_core::ffi_guard::{validate_disjoint_c_buffers, GenerationSlotHandle};

    // Puntero nulo -> rechazado
    assert_eq!(
        validate_disjoint_c_buffers(0, 1024, 0x2000, 1024, 1024).unwrap_err(),
        "ERR_C_ABI_NULL_POINTER"
    );
    // Punteros solapados -> rechazado
    assert_eq!(
        validate_disjoint_c_buffers(0x1000, 1024, 0x1200, 1024, 1024).unwrap_err(),
        "ERR_C_ABI_OVERLAPPING_POINTERS_REJECTED"
    );
    // Punteros disjuntos validos -> aprobado
    assert!(validate_disjoint_c_buffers(0x1000, 1024, 0x2000, 1024, 1024).is_ok());

    // Handle generacional: rechaza token antiguo tras wipe
    let h = GenerationSlotHandle::encode(1, 0xABCD_1234).unwrap();
    assert_eq!(h.decode_and_verify(&[0, 0xABCD_1234, 0, 0]).unwrap(), 1);
    assert_eq!(
        h.decode_and_verify(&[0, 0x9999_8888, 0, 0]).unwrap_err(),
        "ERR_STALE_OR_WIPED_SLOT_HANDLE"
    );
}

#[test]
fn chaos_11_hedged_entropy_pool_survives_stuck_zero_trng() {
    use hpqc_core::hedged_entropy::HedgedSiliconEntropyPool;

    let mut pool = HedgedSiliconEntropyPool::new([0x7Fu8; 32]);
    // Simula TRNG hardware atascado en 100% ceros por fallo termico
    let stuck_zero_trng = [0u8; 32];
    let s1 = pool.derive_hedged_seed(&stuck_zero_trng, 104_921).unwrap();
    let s2 = pool.derive_hedged_seed(&stuck_zero_trng, 104_922).unwrap();

    assert_ne!(s1, [0u8; 32]);
    assert_ne!(s1, s2);
}
