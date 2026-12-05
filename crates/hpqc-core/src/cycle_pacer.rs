//! Marcapasos Monotónico de Ciclos Hardware y Guarda Térmica/Brown-Out (V26.0.0)
//! Neutraliza fluctuaciones de tiempo (timing jitter) causadas por calentamiento o caída de voltaje
//! en ARM Cortex-M4/M7 (DWT CYCCNT) y RISC-V (mcycle).

use core::hint::spin_loop;

pub struct ThermalVoltageGuard {
    pub min_safe_millivolts: u32,
    pub max_safe_celsius: i16,
}

impl ThermalVoltageGuard {
    pub const fn new(min_safe_millivolts: u32, max_safe_celsius: i16) -> Self {
        Self {
            min_safe_millivolts,
            max_safe_celsius,
        }
    }

    /// Pausa el re-keying pesado si el MCU entra en brown-out o estrés térmico extremo
    pub fn is_safe_for_heavy_pqc_rekey(&self, current_mv: u32, current_temp_c: i16) -> bool {
        current_mv >= self.min_safe_millivolts && current_temp_c <= self.max_safe_celsius
    }
}

/// Ecualiza la ventana de ejecución mediante contador de ciclos hardware (DWT / mcycle)
pub fn pace_constant_cycles<F: Fn() -> u64>(
    read_hw_cycles: F,
    start_cycle: u64,
    target_cycle_budget: u64,
) -> Result<u64, &'static str> {
    let elapsed = read_hw_cycles().wrapping_sub(start_cycle);
    if elapsed > target_cycle_budget {
        return Err("ERR_HARDWARE_CYCLE_BUDGET_EXCEEDED_THERMAL_THROTTLE");
    }
    while read_hw_cycles().wrapping_sub(start_cycle) < target_cycle_budget {
        spin_loop();
    }
    Ok(read_hw_cycles().wrapping_sub(start_cycle))
}
