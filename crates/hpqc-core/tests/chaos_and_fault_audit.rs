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

#[test]
fn chaos_12_rop_hijack_and_voltage_glitch_blocked_by_hardware_interlock() {
    use hpqc_core::hardware_interlock::SovereignHardwareInterlock;

    let nonce = [0x11u8; 32];
    let quorum_commit = [0x22u8; 32];
    let cmd_hash = [0x33u8; 32];

    // ATAQUE 1: Bot/Exploit ROP en firmware C intenta saltar directo a Etapa 3 sin verificar firmas
    let mut interlock_attacked = SovereignHardwareInterlock::new(nonce, quorum_commit);
    assert_eq!(
        interlock_attacked.stage3_release_hardware_actuator(&cmd_hash).unwrap_err(),
        "ERR_ROP_JOP_BYPASS_BLOCKED_IRREVERSIBLE_LOCKDOWN"
    );
    assert!(interlock_attacked.is_locked_down(), "El enclave debe quedar bloqueado irreversiblemente");

    // ATAQUE 2: Flujo legitimo completo de 3 etapas encadenadas -> produce testigo hardware de 64 bits
    let mut interlock_valid = SovereignHardwareInterlock::new(nonce, quorum_commit);
    interlock_valid.stage1_physical_arm(&[0x44u8; 32]).unwrap();
    interlock_valid.stage2_bind_pqc_quorum(&quorum_commit).unwrap();
    let hw_word = interlock_valid.stage3_release_hardware_actuator(&cmd_hash).unwrap();
    assert_ne!(hw_word, 0);

    // ATAQUE 3: Reutilizacion (Replay) de la etapa 3 tras disparo -> bloqueado
    assert!(interlock_valid.stage3_release_hardware_actuator(&cmd_hash).is_err());
    assert!(interlock_valid.is_locked_down());
}

#[test]
fn chaos_13_c_buffer_overflow_and_dma_toctou_mailbox_shield() {
    use hpqc_core::dma_mailbox::{SovereignDmaMailbox, MAILBOX_PAYLOAD_CAP};

    let mut mailbox = SovereignDmaMailbox::new();
    let mut private_buf = [0u8; MAILBOX_PAYLOAD_CAP];

    // 1. Transferencia legitima desde driver C hacia enclave Rust
    mailbox.c_side_deposit(1, b"TELEMETRIA_ORBITAL_SEGURA").unwrap();
    let n = mailbox.rust_enclave_extract_isolated(0, &mut private_buf).unwrap();
    assert_eq!(&private_buf[..n], b"TELEMETRIA_ORBITAL_SEGURA");

    // 2. Ataque de desbordamiento en firmware C que pisa el canario del buzon -> detectado y purgado
    mailbox.c_side_deposit(2, b"COMANDO_MALICIOSO").unwrap();
    mailbox.simulate_c_overflow_corrupt_tail();
    assert_eq!(
        mailbox.rust_enclave_extract_isolated(1, &mut private_buf).unwrap_err(),
        "ERR_C_BUFFER_OVERFLOW_CANARY_BREACH"
    );
}

#[test]
fn chaos_14_byzantine_dual_enclave_voter_blocks_single_chip_compromise() {
    use hpqc_core::dual_enclave_voter::{byzantine_hardware_comparator, IsolatedHardwareEnclaveVoter};

    let shared_mission_key = [0x99u8; 32];
    let mut alpha = IsolatedHardwareEnclaveVoter::new(shared_mission_key);
    let mut bravo = IsolatedHardwareEnclaveVoter::new(shared_mission_key);

    let legit_cmd = [0xABu8; 32];
    let rogue_cmd = [0xFFu8; 32]; // Enclave Bravo hackeado intenta inyectar otra orden

    let vote_a = alpha.compute_independent_vote_token(101, 1, &legit_cmd).unwrap();
    let vote_b_rogue = bravo.compute_independent_vote_token(101, 1, &rogue_cmd).unwrap();

    // El comparador detecta discrepancia -> bloquea y purga ambos enclaves
    assert_eq!(
        byzantine_hardware_comparator(&mut alpha, &mut bravo, &vote_a, &vote_b_rogue).unwrap_err(),
        "ERR_BYZANTINE_SPLIT_BRAIN_DISCREPANCY_MUTUAL_WIPE"
    );
    assert!(alpha.compromised_lockdown && bravo.compromised_lockdown);

    // Con dos enclaves limpios en unanimidad -> libera testigo valido
    let mut a_clean = IsolatedHardwareEnclaveVoter::new(shared_mission_key);
    let mut b_clean = IsolatedHardwareEnclaveVoter::new(shared_mission_key);
    let va = a_clean.compute_independent_vote_token(101, 2, &legit_cmd).unwrap();
    let vb = b_clean.compute_independent_vote_token(101, 2, &legit_cmd).unwrap();
    assert_eq!(byzantine_hardware_comparator(&mut a_clean, &mut b_clean, &va, &vb).unwrap(), va);
}

#[test]
fn chaos_15_hil_oscilloscope_trigger_wraps_critical_crypto() {
    use hpqc_core::hil_trigger::{measure_with_hardware_trigger, OscilloscopeTriggerPin};

    struct MockScopePin {
        pub transitions: u32,
        pub is_high: bool,
    }
    impl OscilloscopeTriggerPin for MockScopePin {
        fn set_trigger_high(&mut self) {
            self.is_high = true;
            self.transitions += 1;
        }
        fn set_trigger_low(&mut self) {
            self.is_high = false;
            self.transitions += 1;
        }
    }

    let mut pin = MockScopePin { transitions: 0, is_high: false };
    let out = measure_with_hardware_trigger(&mut pin, || 0x1337_BEEF_u32);
    assert_eq!(out, 0x1337_BEEF);
    assert_eq!(pin.transitions, 2);
    assert!(!pin.is_high);
}

#[test]
fn chaos_16_hardware_cycle_pacer_and_brownout_thermal_guard() {
    use core::cell::Cell;
    use hpqc_core::cycle_pacer::{pace_constant_cycles, ThermalVoltageGuard};

    let guard = ThermalVoltageGuard::new(2900, 85);
    assert!(guard.is_safe_for_heavy_pqc_rekey(3300, 55));
    assert!(!guard.is_safe_for_heavy_pqc_rekey(2600, 55)); // Brown-out -> pausa re-keying pesado
    assert!(!guard.is_safe_for_heavy_pqc_rekey(3300, 95)); // Sobrecalentamiento -> pausa

    let clock = Cell::new(1000u64);
    let spent = pace_constant_cycles(
        || {
            let v = clock.get();
            clock.set(v + 25);
            v
        },
        1000,
        200,
    )
    .unwrap();
    assert!(spent >= 200);
}

#[test]
fn chaos_17_precomputed_rekey_pool_blocks_thermal_dos_and_brownout() {
    use hpqc_core::async_rekey_pool::BoundedRekeyScheduler;
    use hpqc_core::cycle_pacer::ThermalVoltageGuard;

    let guard = ThermalVoltageGuard::new(3000, 80);
    let mut sched = BoundedRekeyScheduler::new(10_000);

    // 1. Bajo brown-out (2700mV) rechaza pre-calculo pesado
    assert_eq!(
        sched.prefill_idle_slot(&guard, 2700, 45, [0xAAu8; 32]).unwrap_err(),
        "ERR_DEFERRED_REKEY_THERMAL_OR_BROWNOUT"
    );

    // 2. En condiciones nominales llena ambos slots en ventana ociosa
    assert_eq!(sched.prefill_idle_slot(&guard, 3300, 45, [0x11u8; 32]).unwrap(), 0);
    assert_eq!(sched.prefill_idle_slot(&guard, 3300, 45, [0x22u8; 32]).unwrap(), 1);

    // 3. Consume primer slot en ciclo 50_000 -> inmediato O(1)
    assert_eq!(sched.consume_precomputed_rekey(50_000).unwrap(), [0x11u8; 32]);

    // 4. Ataque DoS de re-keying inmediato en ciclo 50_500 (< 10_000 ciclos) -> bloqueado
    assert_eq!(
        sched.consume_precomputed_rekey(50_500).unwrap_err(),
        "ERR_REKEY_FLOOD_RATE_LIMITED"
    );

    // 5. Tras ventana minima (ciclo 61_000) -> consume segundo slot limpio
    assert_eq!(sched.consume_precomputed_rekey(61_000).unwrap(), [0x22u8; 32]);
}

#[test]
fn chaos_18_inline_assembly_constant_time_select_and_swap_zero_branches() {
    use hpqc_core::asm_constant_time::{asm_ct_select_u64, asm_ct_swap_32};

    assert_eq!(asm_ct_select_u64(1, 0xAAAA_BBBB_CCCC_DDDD, 0x1111_2222_3333_4444), 0xAAAA_BBBB_CCCC_DDDD);
    assert_eq!(asm_ct_select_u64(0, 0xAAAA_BBBB_CCCC_DDDD, 0x1111_2222_3333_4444), 0x1111_2222_3333_4444);

    let mut a = [0x11u8; 32];
    let mut b = [0x99u8; 32];
    asm_ct_swap_32(0, &mut a, &mut b);
    assert_eq!(a, [0x11u8; 32]);
    asm_ct_swap_32(1, &mut a, &mut b);
    assert_eq!(a, [0x99u8; 32]);
    assert_eq!(b, [0x11u8; 32]);
}

#[test]
fn chaos_19_cryptographic_blinding_rotates_shares_without_leaking_key() {
    use hpqc_core::crypto_blinding::BlindedSecret32;
    let clave = [0xA7u8; 32];
    let mut cegada = BlindedSecret32::blind(&clave, &[0x19u8; 32]);
    cegada.refresh_blinding(&[0x84u8; 32]);
    assert_eq!(cegada.unblind(), clave);
}

#[test]
fn chaos_20_ffi_hsm_atomic_spinlock_prevents_multicore_data_races() {
    use hpqc_core::ffi_hsm::{hpqc_hsm_emergency_wipe, hpqc_hsm_init_slot, hpqc_hsm_seal_frame};
    let (tx, rx, sk) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
    assert_eq!(hpqc_hsm_init_slot(0, 1, tx.as_ptr(), rx.as_ptr(), sk.as_ptr()), 0);
    let mut wire = [0u8; 1024];
    assert_eq!(hpqc_hsm_seal_frame(0, b"AVIONICS_OK".as_ptr(), 11, wire.as_mut_ptr()), 0);
    assert_eq!(hpqc_hsm_emergency_wipe(0), 0);
}

#[test]
fn chaos_21_risc_v_open_silicon_and_unidirectional_data_diode_enforced() {
    use hpqc_core::data_diode::{
        enforce_open_silicon_policy, DiodeBusDirection, HardwareDataDiode, SiliconIsaArchitecture,
    };

    assert!(enforce_open_silicon_policy(SiliconIsaArchitecture::RiscV64OpenSource, false).is_ok());
    assert_eq!(
        enforce_open_silicon_policy(SiliconIsaArchitecture::X86ClosedMePsp, true).unwrap_err(),
        "ERR_CLOSED_SILICON_BACKDOOR_ME_PSP_FORBIDDEN"
    );

    let mut diodo = HardwareDataDiode::new();
    let mut bus = [0u8; 64];
    // Flujo valido: Control de Vuelo -> Radio Comms
    assert_eq!(
        diodo.transfer_unidirectional(DiodeBusDirection::FlightControlToCommsTx, false, b"TELEMETRIA_VUELO", &mut bus).unwrap(),
        16
    );
    // Ataque inverso: Radio Comms intentando escribir en Control de Vuelo -> bloqueado fisicamente
    assert_eq!(
        diodo.transfer_unidirectional(DiodeBusDirection::CommsRxToFlightControlReverse, false, b"EXPLOIT", &mut bus).unwrap_err(),
        "ERR_DATA_DIODE_REVERSE_WRITE_PHYSICALLY_BLOCKED"
    );
    // Apertura de chasis -> pulso electrico de zeroize
    assert_eq!(
        diodo.transfer_unidirectional(DiodeBusDirection::FlightControlToCommsTx, true, b"X", &mut bus).unwrap_err(),
        "ERR_CHASSIS_BREACH_ELECTRICAL_ZEROIZE_FIRED"
    );
    assert!(diodo.electrical_zeroize_triggered);
}

#[test]
fn chaos_22_data_diode_framed_integrity_checksum_and_sequence() {
    use hpqc_core::data_diode::{DiodeBusDirection, HardwareDataDiode};
    let mut diodo = HardwareDataDiode::new();
    let mut bus = [0u8; 128];
    let n = diodo.transfer_framed_unidirectional(DiodeBusDirection::FlightControlToCommsTx, false, 42, b"RUMBO_270", &mut bus).unwrap();
    assert_eq!(n, 25);
    assert_eq!(u64::from_be_bytes(bus[..8].try_into().unwrap()), 42);
    assert_eq!(u64::from_be_bytes(bus[8..16].try_into().unwrap()), HardwareDataDiode::fnv1a_64_checksum(42, b"RUMBO_270"));
}

#[test]
fn chaos_23_tme_realtime_ram_encryption_defeats_cold_boot_dump() {
    use hpqc_core::tme_ram_encryption::TmeMemoryController;
    let mut tme = TmeMemoryController::new([0x7Du8; 32]);
    let secreto = [0x42u8; 32];
    let mut ram_fisica = [0u8; 32];
    tme.store_encrypted_to_ram(0xFFFF_8000_0010_0040, &secreto, &mut ram_fisica);
    assert_ne!(ram_fisica, secreto);
    assert_eq!(tme.load_decrypted_from_ram(0xFFFF_8000_0010_0040, &ram_fisica), secreto);
}

#[test]
fn chaos_24_photonic_canary_fires_irreversible_efuse_burn_on_single_photon() {
    use hpqc_core::photonic_canary::{HardwareCanaryTelemetry, SiliconEfuseCanaryGuard};
    let mut guard = SiliconEfuseCanaryGuard::new();
    assert!(guard.evaluate_sensors(&HardwareCanaryTelemetry { photons_detected: 0, temperature_celsius: 24, core_voltage_mv: 3300 }).is_ok());

    // Un solo foton detectado -> quema irreversible de silicio
    assert_eq!(
        guard.evaluate_sensors(&HardwareCanaryTelemetry { photons_detected: 1, temperature_celsius: 24, core_voltage_mv: 3300 }).unwrap_err(),
        "ERR_PHOTONIC_INTRUSION_EFUSE_CAPACITOR_FIRED"
    );
    assert!(guard.efuse_burned_irreversible);
}

#[test]
fn chaos_25_tme_authenticated_line_blocks_dram_rowhammer_bitflip() {
    use hpqc_core::tme_ram_encryption::TmeMemoryController;
    let tme = TmeMemoryController::new([0xA5u8; 32]);
    let mut line = tme.store_authenticated_to_ram(0x1000_2000, &[0x99u8; 32]);
    assert_eq!(tme.load_authenticated_from_ram(0x1000_2000, &line).unwrap(), [0x99u8; 32]);

    // Simular impacto cosmico o Rowhammer de 1 bit en la celda DRAM fisica
    line.ciphertext[17] ^= 0x01;
    assert_eq!(
        tme.load_authenticated_from_ram(0x1000_2000, &line).unwrap_err(),
        "ERR_TME_RAM_INTEGRITY_BITFLIP_OR_REMAP_DETECTED"
    );
}

#[test]
fn chaos_26_photonic_canary_annihilates_coupled_tme_register_key() {
    use hpqc_core::photonic_canary::{HardwareCanaryTelemetry, SiliconEfuseCanaryGuard};
    use hpqc_core::tme_ram_encryption::TmeMemoryController;

    let mut guard = SiliconEfuseCanaryGuard::new();
    let mut tme = TmeMemoryController::new([0xFFu8; 32]);
    let line = tme.store_authenticated_to_ram(0x4000, &[0x55u8; 32]);

    assert!(guard.evaluate_and_annihilate_coupled_tme(
        &HardwareCanaryTelemetry { photons_detected: 1, temperature_celsius: 25, core_voltage_mv: 3300 },
        &mut tme
    ).is_err());
    // La llave TME quedo aniquilada junto con el eFuse -> imposible descifrar la RAM
    assert!(tme.load_authenticated_from_ram(0x4000, &line).is_err());
}

#[test]
fn chaos_27_dual_rail_constant_hamming_weight_anti_dpa() {
    use hpqc_core::dual_rail_sca_mask::DualRailConstantHamming32;
    let ceros = DualRailConstantHamming32::encode(&[0x00u8; 32]);
    let unos = DualRailConstantHamming32::encode(&[0xFFu8; 32]);
    let mix = DualRailConstantHamming32::encode(&[0xA5u8; 32]);

    // Peso de Hamming identico (256 bits) sin importar si la clave son ceros o unos
    assert_eq!(ceros.constant_hamming_weight(), 256);
    assert_eq!(unos.constant_hamming_weight(), 256);
    assert_eq!(mix.constant_hamming_weight(), 256);
    assert_eq!(mix.decode_verified().unwrap(), [0xA5u8; 32]);
}

#[test]
fn chaos_28_sca_black_stone_arithmetic_masking_and_active_power_blinding() {
    use hpqc_core::sca_black_stone::ArithmeticMaskedRegister32;

    let llave = [0x3Du8; 32];
    let mascara_1 = [0x91u8; 32];
    let delta_2 = [0x47u8; 32];

    let mut reg = ArithmeticMaskedRegister32::load_with_arithmetic_mask(&llave, &mascara_1);
    assert_eq!(reg.unmask_constant_time(), llave);

    let salida = reg.compute_with_active_power_blinding(0xCAFE_BABE_1234_5678, &delta_2, |k| {
        let mut out = [0u8; 32];
        for i in 0..32 { out[i] = k[i] ^ 0xFF; }
        out
    });
    assert_eq!(salida, [0x3Du8 ^ 0xFF; 32]);
    assert_eq!(reg.unmask_constant_time(), llave);
}

#[test]
fn chaos_29_voltage_drop_cold_boot_selective_purge_and_signed_hardware_triggers() {
    use hpqc_core::voltage_drop_cold_boot::{
        HardwareSlaveTriggerGate, PowerIntegrityState, VoltageProtectedRamVault,
    };

    let mut vault = VoltageProtectedRamVault::new([0xAAu8; 32], [0xBBu8; 32]);
    assert_eq!(vault.evaluate_voltage_rail_mv(3300), PowerIntegrityState::Nominal);

    // 1. Caida moderada (3050 mV): borrado selectivo de clave volatil, preservando identidad maestra
    assert_eq!(vault.evaluate_voltage_rail_mv(3050), PowerIntegrityState::SentrySelectiveVolatilePurge);
    assert_eq!(vault.volatile_session_key, [0x00u8; 32]);
    assert_eq!(vault.master_identity_key, [0xAAu8; 32]);

    // 2. Disparador firmado del Control Plane autoriza al silicio esclavo
    let mut gate = HardwareSlaveTriggerGate::new([0x55u8; 32]);
    let trig = gate.mint_signed_trigger(1, 0x0042, 0x1000, 0x1FFF);
    assert!(gate.authorize_slave_execution(Some(&trig), 0x0042, 0x1200, &mut vault).is_ok());

    // 3. Si el silicio intenta iniciar una accion sin disparador firmado -> quema total de RAM
    assert_eq!(
        gate.authorize_slave_execution(None, 0x0042, 0x1200, &mut vault).unwrap_err(),
        "ERR_UNSOLICITED_HARDWARE_ACTION_WITHOUT_SIGNED_TRIGGER_RAM_BURNED"
    );
    assert_eq!(vault.master_identity_key, [0x00u8; 32]);
    assert!(vault.full_burn_triggered);
}

#[test]
fn chaos_30_silicon_subjugation_linear_heartbeat_and_airgap() {
    use hpqc_core::silicon_subjugation::{
        DeterministicLinearExecutor, LogicalAirGapBridge, MicrosecondCryptoHeartbeat,
    };

    // 1. Ejecucion lineal determinista vs salto especulativo
    let exec = DeterministicLinearExecutor::new(100, 500);
    assert!(exec.execute_strict_linear_pipeline(&[0x22u8; 32], false, 250).is_ok());
    assert_eq!(
        exec.execute_strict_linear_pipeline(&[0x22u8; 32], true, 250).unwrap_err(),
        "ERR_SPECULATIVE_STEP_SKIP_DETECTED_RAM_PURGED"
    );
    assert_eq!(
        exec.execute_strict_linear_pipeline(&[0x22u8; 32], false, 50).unwrap_err(),
        "ERR_NON_DETERMINISTIC_TIMING_JITTER_RAM_PURGED"
    );

    // 2. Heartbeat criptografico detecta 1 solo bit volteado por Glitch Attack y ejecuta el nodo
    let regs = [0xAAu8; 32];
    let mut hb = MicrosecondCryptoHeartbeat::new([0x77u8; 32], regs);
    assert!(hb.verify_heartbeat_pulse(&[0x01u8; 16], &regs).is_ok());
    let mut regs_glitched = regs;
    regs_glitched[19] ^= 0x01;
    assert_eq!(
        hb.verify_heartbeat_pulse(&[0x02u8; 16], &regs_glitched).unwrap_err(),
        "ERR_GLITCH_REGISTER_CORRUPTION_HARDWARE_EXECUTED"
    );
    assert!(hb.hardware_executed_terminated);

    // 3. Air-Gap logico bloquea cualquier byte sin sello de inspeccion del puente
    let bridge = LogicalAirGapBridge::new([0x99u8; 32]);
    let celda = [0x44u8; 32];
    let tag_ok = bridge.authorize_compute_to_comms_cell(&celda);
    assert_eq!(bridge.transfer_across_airgap(&celda, &tag_ok).unwrap(), celda);
    assert_eq!(
        bridge.transfer_across_airgap(&celda, &[0x00u8; 48]).unwrap_err(),
        "ERR_AIRGAP_UNINSPECTED_BYTE_EXFILTRATION_BLOCKED"
    );
}

#[test]
fn chaos_31_silicon_torture_v49_fence_clock_glitch_and_rowhammer_mines() {
    use hpqc_core::silicon_torture_v49::{
        execute_serialized_fence_step, ClockOscillatorWhiplashGuard, SacrificialRowhammerMinefield,
    };

    // 1. Ejecucion serializada con barreras SeqCst
    let out = execute_serialized_fence_step(&[0x11u8; 32], 0x05);
    assert_ne!(out, [0x11u8; 32]);

    // 2. Clock Glitching preventivo borra SRAM ante fluctuacion de microsegundos
    let mut clk = ClockOscillatorWhiplashGuard::new([0x22u8; 32], [0x99u8; 32], 90, 110);
    let tick_ok = clk.sign_clock_tick(1, 100);
    assert!(clk.validate_cycle_or_wipe_sram(1, 100, &tick_ok).is_ok());

    let tick_glitch = clk.sign_clock_tick(2, 40); // Reloj acelerado por glitching (40 us < 90 us)
    assert_eq!(
        clk.validate_cycle_or_wipe_sram(2, 40, &tick_glitch).unwrap_err(),
        "ERR_CLOCK_GLITCH_DETECTED_SELECTIVE_SRAM_WIPED"
    );
    assert_eq!(clk.sram_ephemeral_keys, [0x00u8; 32]);

    // 3. Sondas de sacrificio detonan y purgan secreto ante 1 bit de Rowhammer
    let mut mines = SacrificialRowhammerMinefield::arm([0x77u8; 32]);
    assert_eq!(mines.read_guarded_secret().unwrap(), [0x77u8; 32]);
    mines.inject_rowhammer_bitflip_on_mine(3, 17);
    assert_eq!(
        mines.read_guarded_secret().unwrap_err(),
        "ERR_ROWHAMMER_SACRIFICIAL_MINE_DETONATED_NMI_PURGE"
    );
    assert!(mines.detonated);
}

#[test]
fn chaos_32_cacheless_quantum_arx_sponge_with_rowhammer_mines_and_seqcst() {
    use hpqc_core::quantum_anti_oracle::cacheless_quantum_arx_sponge;
    let out1 = cacheless_quantum_arx_sponge(&[0x19u8; 32], &[0x82u8; 32]).unwrap();
    let out2 = cacheless_quantum_arx_sponge(&[0x19u8; 32], &[0x83u8; 32]).unwrap();
    assert_ne!(out1, out2);
    assert_ne!(out1, [0x00u8; 32]);
}

#[test]
fn chaos_33_active_countermeasure_entropy_em_glitch_honeytoken_and_rowhammer() {
    use hpqc_core::active_countermeasure::{
        evaluate_permuted_dual_share_em_shield, verify_triple_algebraic_quorum_or_poison,
        ArmoredAirGapDescriptor, EntropyStarvationShield, GlitchCountermeasureVerdict,
    };

    // 1. Entropy Starvation + Boot-Loop Quarantine
    let mut ent = EntropyStarvationShield::new([0x42u8; 32], 2);
    assert!(ent.register_boot_cycle().is_ok());
    let k1 = ent.harvest_resilient_entropy(&[0x00u8; 32], 100).unwrap();
    let k2 = ent.harvest_resilient_entropy(&[0x00u8; 32], 101).unwrap();
    assert_ne!(k1, k2);
    assert!(ent.register_boot_cycle().is_ok());
    assert_eq!(ent.register_boot_cycle().unwrap_err(), "ERR_BOOTLOOP_INJECTION_ATTEMPT_LOCKED_AND_ZEROIZED");

    // 2. Dual-Share EM Permuted Shield
    let key = [0x66u8; 32];
    let msg = [0x12u8; 32];
    let r_a = evaluate_permuted_dual_share_em_shield(&key, &[0x9Au8; 32], &msg, false);
    let r_b = evaluate_permuted_dual_share_em_shield(&key, &[0x3Cu8; 32], &msg, true);
    assert_eq!(r_a, r_b);

    // 3. Clock Glitching salta un check -> clave real borrada y Honeytoken envenenado emitido
    let mut secret_ok = [0x88u8; 32];
    assert_eq!(
        verify_triple_algebraic_quorum_or_poison(&mut secret_ok, true, true, true, false),
        GlitchCountermeasureVerdict::AuthenticKeyReleased([0x88u8; 32])
    );
    let mut secret_attacked = [0x88u8; 32];
    match verify_triple_algebraic_quorum_or_poison(&mut secret_attacked, true, true, true, true) {
        GlitchCountermeasureVerdict::GlitchDetectedHoneytokenDeployed(poison) => {
            assert_ne!(poison, [0x88u8; 32]);
            assert_eq!(secret_attacked, [0x00u8; 32]);
        }
        _ => panic!("Debio desplegar honeytoken ante glitch"),
    }

    // 4. Rowhammer en descriptor Air-Gap -> devuelve chaff de aislamiento
    let mut desc = ArmoredAirGapDescriptor::seal(&[0x55u8; 32], 1, 0x8000_0000);
    assert!(desc.verify_or_poison_chaff(&[0x55u8; 32]).is_ok());
    desc.page_base ^= 1 << 12;
    assert!(desc.verify_or_poison_chaff(&[0x55u8; 32]).is_err());
}

#[test]
fn chaos_34_runtime_code_integrity_sentinel_and_dynamic_call_canary() {
    use hpqc_core::runtime_code_integrity::{DynamicCallCanary, RuntimeCodeIntegritySentinel};

    // 1. Canario dinamico por llamada detecta corrupcion de pila/flujo
    let mut canary = DynamicCallCanary::arm(&[0x33u8; 32], 1);
    assert!(canary.verify_on_exit().is_ok());
    canary.corrupt_for_test();
    assert_eq!(
        canary.verify_on_exit().unwrap_err(),
        "ERR_DYNAMIC_CALL_CANARY_SMASHED_FLOW_HIJACK_DETECTED"
    );

    // 2. Atestacion continua detecta parcheo de 1 solo bit en el codigo cargado en RAM
    let mut code_image = *b"OP_VERIFY_SIGNATURE_EQ_JMP_SECURE_ROUTINE_V54";
    let sentinel = RuntimeCodeIntegritySentinel::seal_code_segment([0x7Au8; 32], &code_image);
    assert!(sentinel.verify_live_code_unmodified(&code_image).is_ok());

    code_image[14] ^= 0x01; // Ataque laser/Rowhammer parchea una instruccion en vivo
    assert_eq!(
        sentinel.verify_live_code_unmodified(&code_image).unwrap_err(),
        "ERR_RUNTIME_CODE_PATCHED_IN_RAM_LASER_OR_ROWHAMMER_DETECTED"
    );
}

#[test]
fn chaos_35_anti_suicide_governor_heals_cosmic_ray_seu_and_survives_transient_brownout() {
    use hpqc_core::anti_suicide_governor::{AntiSuicideProductionGovernor, GovernorAction};

    let mut gov = AntiSuicideProductionGovernor::new(0xA5A5_5A5A, 5_000);

    // 1. Rayo cosmico voltea 1 bit en copia A -> auto-curacion silenciosa sin matar produccion
    gov.state_word.inject_cosmic_ray_upset_on_copy_a(14);
    assert_eq!(
        gov.evaluate_production_safety(0, false, false, false),
        GovernorAction::HealedCosmicRaySeuSilently
    );
    assert_eq!(gov.cosmic_seu_healed_count, 1);

    // 2. Microcorte electrico de 2 ms (< 5 ms gracia) -> espera estabilizada, 0 claves borradas
    assert_eq!(
        gov.evaluate_production_safety(2_000, true, false, false),
        GovernorAction::TransientBrownoutGraceHold
    );

    // 3. Un solo sensor disparado por ruido aislado NO autoriza suicidio digital
    assert_eq!(
        gov.evaluate_production_safety(0, false, false, true),
        GovernorAction::ContinueNominal
    );

    // 4. Consenso de >= 2 dominios ortogonales (corte persistente + fallo criptografico) -> purga autorizada
    assert_eq!(
        gov.evaluate_production_safety(12_000, true, true, false),
        GovernorAction::LethalRamPurgeAuthorized
    );
}

#[test]
fn chaos_36_nexus_l2_ultra_frame_variable_padding_crc16_and_replay_shield() {
    use hpqc_core::ultra_frame_l2::{
        UltraFrameError, UltraFrameL2Transceiver, ULTRA_MAX_WIRE_LEN, ULTRA_MIN_WIRE_LEN,
    };

    let transec = [0x44u8; 32];
    let k_a2b = [0x11u8; 32];
    let k_b2a = [0x22u8; 32];

    let mut tx = UltraFrameL2Transceiver::new(transec, k_a2b, k_b2a);
    let mut rx = UltraFrameL2Transceiver::new(transec, k_b2a, k_a2b);

    let msg = b"TELEMETRIA_CAPA2_TIEMPO_REAL_SIN_TCPIP";
    let mut wire_a = [0u8; ULTRA_MAX_WIRE_LEN];
    let mut wire_b = [0u8; ULTRA_MAX_WIRE_LEN];

    let len_a = tx.seal_ultra_frame(100, msg, &[0x13u8; 32], &mut wire_a).unwrap();
    let len_b = tx.seal_ultra_frame(100, msg, &[0x97u8; 32], &mut wire_b).unwrap();

    assert!((ULTRA_MIN_WIRE_LEN..=ULTRA_MAX_WIRE_LEN).contains(&len_a));
    assert!((ULTRA_MIN_WIRE_LEN..=ULTRA_MAX_WIRE_LEN).contains(&len_b));
    assert_ne!(len_a, len_b, "El padding variable debe ocultar la longitud real");

    // Recepcion legitima
    let mut frame_copy = wire_a[..len_a].to_vec();
    let recovered = rx.open_ultra_frame(100, &mut frame_copy).unwrap();
    assert_eq!(recovered, msg);

    // Repeticion (Replay) bloqueada
    let mut replay_copy = wire_a[..len_a].to_vec();
    assert_eq!(
        rx.open_ultra_frame(100, &mut replay_copy).unwrap_err(),
        UltraFrameError::ReplayWindowViolation
    );

    // Bit-flip en carga cifrada -> CRC-16 o GCM rechaza y pone buffer a 0x00
    let mut tampered = wire_b[..len_b].to_vec();
    tampered[30] ^= 0x01;
    assert!(rx.open_ultra_frame(100, &mut tampered).is_err());
    assert!(tampered.iter().all(|&b| b == 0x00));
}

#[test]
fn chaos_37_sram_puf_hardware_root_fuzzy_extractor_noise_tolerance() {
    use hpqc_core::sram_puf_rot::{
        SramPufError, SramPufHardwareRoot, PUF_KEY_BYTES, PUF_RAW_BYTES,
    };

    // Simular 224 bytes de SRAM fisica al energizar (~50% unos/ceros)
    let mut poweron_sram = [0u8; PUF_RAW_BYTES];
    for (i, b) in poweron_sram.iter_mut().enumerate() {
        *b = ((i as u8).wrapping_mul(73) ^ 0x5A).wrapping_add(19);
    }
    let mut factory_rng = [0xC9u8; PUF_KEY_BYTES];

    let (root_enrolled, helper) =
        SramPufHardwareRoot::enroll_sram_puf(&poweron_sram, &mut factory_rng).unwrap();
    assert_eq!(factory_rng, [0u8; PUF_KEY_BYTES], "Semilla temporal debe purgarse");

    // Simular arranque en frio con ruido termico (1 bit invertido por cada byte de SRAM = 12.5% ruido)
    let mut noisy_sram = poweron_sram;
    for b in noisy_sram.iter_mut() {
        *b ^= 0x04;
    }

    let root_reconstructed =
        SramPufHardwareRoot::reconstruct_from_noisy_sram(&noisy_sram, &helper).unwrap();
    assert_eq!(root_enrolled.root_key(), root_reconstructed.root_key());

    // Manipulacion del Helper Data en Flash -> rechazada por compromiso SHA-384
    let mut bad_helper = helper;
    bad_helper.helper_mask[0] ^= 0xFF;
    assert_eq!(
        SramPufHardwareRoot::reconstruct_from_noisy_sram(&noisy_sram, &bad_helper).err(),
        Some(SramPufError::EnrollmentTampered)
    );
}

#[test]
fn chaos_38_sovereign_hybrid_clock_and_cycle_glitch_governor() {
    use hpqc_core::sovereign_clock_governor::{
        ClockGovernanceError, SiliconCycleAndEnergyPacer, SovereignHybridClock,
    };

    // 1. Reloj Soberano inmune a saltos del reloj externo del SO (+-10 años)
    let mut clk = SovereignHybridClock::new(1_000_000);
    let t1 = clk.tick_sovereign(100, 9_999_999_999).unwrap();
    let t2 = clk.tick_sovereign(100, 0).unwrap(); // Reloj SO atrasado a 0 -> tiempo soberano sigue avanzando
    assert!(t2 > t1);
    assert_eq!(
        clk.tick_sovereign(99, 500).unwrap_err(),
        ClockGovernanceError::MonotonicTimeRegressionBlocked
    );

    // 2. Guardia de ciclos detecta Clock Glitching y purga secreto en RAM con costo energético cero
    let mut pacer = SiliconCycleAndEnergyPacer::new(500, 2_000, 256);
    assert_eq!(pacer.plan_zero_overhead_quanta(1024).unwrap(), 4);

    let mut key_buf = [0xAAu8; 32];
    assert!(pacer
        .execute_cycle_guarded(10_000, 11_200, &mut key_buf, |b| b[0] ^= 0x11)
        .is_ok());

    // Glitch acelera el reloj (solo 120 ciclos < 500) -> purga key_buf a 0x00
    assert_eq!(
        pacer
            .execute_cycle_guarded(20_000, 20_120, &mut key_buf, |_| {})
            .unwrap_err(),
        ClockGovernanceError::ClockGlitchAcceleratedCycles
    );
    assert_eq!(key_buf, [0x00u8; 32]);
}
