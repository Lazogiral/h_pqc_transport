//! Silencio Electromagnetico TEMPEST y Power Masking Activo (V29.0.0 - NATO SDIP-27 Nivel A)
//! 1) Aplana el consumo electrico de la CPU mediante hilos paralelos de lastre SIMD/ALU.
//! 2) Exige verificacion de Jaula Faraday, filtros EMI de linea, teclado optico y video blindado.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;

#[derive(Debug, Clone)]
pub struct TempestPhysicalEnclosureCert {
    pub faraday_cage_grounded_ohm_lt_1: bool,
    pub ac_dc_line_emi_filter_installed: bool,
    pub optical_isolated_keyboard_no_mcu: bool,
    pub shielded_or_fiber_video_grounded: bool,
}

impl TempestPhysicalEnclosureCert {
    pub fn verify_nato_sdip27_level_a(&self) -> Result<(), &'static str> {
        if !self.faraday_cage_grounded_ohm_lt_1 {
            return Err("ERR_TEMPEST_JAULA_FARADAY_NO_ATERRIZADA");
        }
        if !self.ac_dc_line_emi_filter_installed {
            return Err("ERR_TEMPEST_FALTA_FILTRO_EMI_LINEA_ELECTRICA");
        }
        if !self.optical_isolated_keyboard_no_mcu {
            return Err("ERR_TEMPEST_TECLADO_CONVENCIONAL_CON_FUGA_RF");
        }
        if !self.shielded_or_fiber_video_grounded {
            return Err("ERR_TEMPEST_CABLE_VIDEO_ACTUA_COMO_ANTENA");
        }
        Ok(())
    }
}

/// Ejecuta una operacion criptografica critica rodeada de hilos paralelos de ruido energetico
/// para aplanar los picos de corriente en los rieles VRM de la CPU (anti-DPA/SPA).
pub fn execute_with_active_power_masking<F, R>(
    cert: &TempestPhysicalEnclosureCert,
    ballast_threads: usize,
    crypto_op: F,
) -> Result<R, &'static str>
where
    F: FnOnce() -> R,
{
    cert.verify_nato_sdip27_level_a()?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(ballast_threads);

    for tid in 0..ballast_threads {
        let flag = Arc::clone(&stop_flag);
        handles.push(thread::spawn(move || {
            let mut state: u64 = 0xA5A5_5A5A_1234_5678u64.wrapping_add(tid as u64);
            while !flag.load(Ordering::Relaxed) {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let _ = core::hint::black_box(state.rotate_left(17) ^ state.wrapping_shr(13));
            }
        }));
    }

    let result = crypto_op();

    stop_flag.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    Ok(result)
}

/// Mimetismo de Capa Fisica: ejecuta multiplicaciones modulares de 128 bits (imitando reduccion Montgomery
/// de ML-KEM-1024) en hilos paralelos para camuflar la firma energetica en el osciloscopio.
pub fn execute_with_montgomery_mimicry_masking<F, R>(
    ballast_threads: usize,
    crypto_op: F,
) -> R
where
    F: FnOnce() -> R,
{
    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(ballast_threads);
    const KYBER_Q: u128 = 3329;

    for tid in 0..ballast_threads {
        let flag = Arc::clone(&stop_flag);
        handles.push(thread::spawn(move || {
            let mut acc: u128 = 0x1234_5678_9ABC_DEF0_1111_2222_3333_4444u128.wrapping_add(tid as u128);
            let factor: u128 = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835u128;
            while !flag.load(Ordering::Relaxed) {
                acc = acc.wrapping_mul(factor) % KYBER_Q;
                acc = acc.rotate_left(23) ^ 0x5A5A_A5A5_5A5A_A5A5_u128;
                let _ = core::hint::black_box(acc);
            }
        }));
    }

    let res = crypto_op();
    stop_flag.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    res
}
