//! Orquestador de Ruido Blanco Electromagnetico Multi-Nucleo (V49.0.0)
//! Ejecuta cargas matematicas pesadas en hilos paralelos mientras el nucleo principal procesa
//! la operacion critica, ocultando la firma electromagnetica bajo caos termico/EM controlado.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;

pub fn execute_under_multicore_em_white_noise<F, T>(worker_threads: usize, critical_op: F) -> T
where
    F: FnOnce() -> T,
{
    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(worker_threads);

    for tid in 0..worker_threads {
        let flag = Arc::clone(&stop_flag);
        handles.push(thread::spawn(move || {
            let mut acc: u128 = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C834u128 ^ (tid as u128);
            while !flag.load(Ordering::Acquire) {
                acc = std::hint::black_box(acc.wrapping_mul(0x5851_F42D_4C95_7F2D).rotate_left(19) ^ 0xA5A5_5A5A_A5A5_5A5A);
            }
            std::hint::black_box(acc);
        }));
    }

    let result = critical_op();
    stop_flag.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    result
}
