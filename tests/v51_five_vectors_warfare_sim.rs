use h_pqc_transport::toolchain_ddc_verifier::verify_diverse_double_compiled_binaries;
use hpqc_core::active_countermeasure::{
    evaluate_permuted_dual_share_em_shield, verify_triple_algebraic_quorum_or_poison,
    ArmoredAirGapDescriptor, EntropyStarvationShield, GlitchCountermeasureVerdict,
};
use std::collections::HashSet;

#[test]
fn sim_01_ataque_agotamiento_entropia_y_bucle_reinicio() {
    let mut escudo = EntropyStarvationShield::new([0x9Du8; 32], 2);

    // El atacante satura el TRNG con 200 muestras muertas (todo ceros / todo unos)
    let mut salidas_unicas = HashSet::new();
    for ciclo in 0..200u64 {
        let muestra_muerta = if ciclo % 2 == 0 { [0x00u8; 32] } else { [0xFFu8; 32] };
        let entropia = escudo.harvest_resilient_entropy(&muestra_muerta, ciclo).unwrap();
        assert_ne!(entropia, [0x00u8; 32]);
        assert!(salidas_unicas.insert(entropia), "Colision detectada bajo ataque de inanicion TRNG");
    }

    // El atacante intenta forzar un bucle de reinicio infinito para inyectar codigo en boot
    assert!(escudo.register_boot_cycle().is_ok());
    assert!(escudo.register_boot_cycle().is_ok());
    assert_eq!(
        escudo.register_boot_cycle().unwrap_err(),
        "ERR_BOOTLOOP_INJECTION_ATTEMPT_LOCKED_AND_ZEROIZED"
    );
    assert!(escudo.quarantined_bootloop);
}

#[test]
fn sim_02_ataque_sonda_em_campo_cercano_correlacion_dpa() {
    let clave_ceros = [0x00u8; 32];
    let clave_unos = [0xFFu8; 32];
    let mensaje = [0x42u8; 32];

    // Simula 500 capturas de sonda EM con mascaras rotativas y orden de ejecucion permutado
    let mut hw_ceros_total = 0u64;
    let mut hw_unos_total = 0u64;
    for ronda in 0..500u64 {
        let mut mask = [0u8; 32];
        for b in 0..32 {
            mask[b] = ((ronda.wrapping_mul(31).wrapping_add(b as u64 * 17)) & 0xFF) as u8;
        }
        let permutar = (ronda & 1) == 1;
        let out_0 = evaluate_permuted_dual_share_em_shield(&clave_ceros, &mask, &mensaje, permutar);
        let out_1 = evaluate_permuted_dual_share_em_shield(&clave_unos, &mask, &mensaje, permutar);

        // El atacante observa el estado enmascarado (out ^ mask), cuya media Hamming converge a ~128 bits
        for i in 0..32 {
            hw_ceros_total += (out_0[i] ^ mask[i]).count_ones() as u64;
            hw_unos_total += (out_1[i] ^ mask[i]).count_ones() as u64;
        }
    }
    let media_0 = hw_ceros_total / 500;
    let media_1 = hw_unos_total / 500;
    assert!((110..=146).contains(&media_0));
    assert!((110..=146).contains(&media_1));
}

#[test]
fn sim_03_ataque_reloj_fantasma_clock_glitching_despliega_honeytoken() {
    let clave_secreta_real = [0xC7u8; 32];
    let mut memoria_clave = clave_secreta_real;

    // El atacante inyecta un pulso de reloj que logra saltar la primera validacion (glitch = true)
    let veredicto = verify_triple_algebraic_quorum_or_poison(
        &mut memoria_clave,
        true,
        true,
        true,
        true, // Salto de instruccion por Clock Glitch
    );

    match veredicto {
        GlitchCountermeasureVerdict::GlitchDetectedHoneytokenDeployed(honeytoken) => {
            // La clave real fue destruida en RAM y el atacante recibe un senuelo envenenado
            assert_eq!(memoria_clave, [0x00u8; 32]);
            assert_ne!(honeytoken, clave_secreta_real);
        }
        GlitchCountermeasureVerdict::AuthenticKeyReleased(_) => {
            panic!("El Clock Glitching logro saltarse la validacion");
        }
    }
}

#[test]
fn sim_04_ataque_rowhammer_selectivo_tabla_paginas_airgap_red_to_black() {
    let auth_key = [0x3Eu8; 32];
    let mut descriptor = ArmoredAirGapDescriptor::seal(&auth_key, 0x0001_0002, 0xFFFF_8000_0000);
    assert!(descriptor.verify_or_poison_chaff(&auth_key).is_ok());

    // El atacante martillea filas DRAM adyacentes y logra voltear 1 bit en domain_id o page_base
    descriptor.domain_id ^= 1 << 7;
    let respuesta_hacia_red = descriptor.verify_or_poison_chaff(&auth_key).unwrap_err();
    assert_eq!(respuesta_hacia_red, [0xFFu8; 32]);
}

#[test]
fn sim_05_ataque_troyano_toolchain_reflections_on_trusting_trust() {
    let binario_limpio_gcc = b"ELF64_HPQC_CORE_SECTION_TEXT_99887766554433221100";
    let mut binario_troyanizado_llvm = binario_limpio_gcc.to_vec();
    // El compilador comprometido inserta un backdoor de 1 byte en el binario final
    binario_troyanizado_llvm[28] ^= 0x01;

    assert_eq!(
        verify_diverse_double_compiled_binaries(binario_limpio_gcc, &binario_troyanizado_llvm).unwrap_err(),
        "ERR_TRUSTING_TRUST_TOOLCHAIN_BACKDOOR_DETECTED_EXECUTION_HALTED"
    );
}
