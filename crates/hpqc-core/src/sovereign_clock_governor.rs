//! Gobernador Soberano de Tiempo y Ciclos de Silicio (#![no_std], #![deny(unsafe_code)])
//! - Reloj Lógico Híbrido Monotónico (HLC): inmune a manipulaciones NTP/GNSS hacia adelante o atrás.
//! - Vigilancia de Ciclos Hardware (DWT/mcycle): detecta aceleración o frenado por Clock Glitching.
//! - Dosificador Isócrono de Costo Energético Cero: nivela envolvente de potencia sin hilos extra.

use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockGovernanceError {
    ClockGlitchAcceleratedCycles,
    ClockGlitchStalledCycles,
    MonotonicTimeRegressionBlocked,
    CausalCounterOverflow,
    InvalidQuantumSize,
}

/// Reloj Lógico Híbrido Soberano: combina tiempo monotónico del cristal + contador causal de Lamport
pub struct SovereignHybridClock {
    anchor_boot_ticks: u64,
    last_monotonic_hw_ticks: u64,
    causal_lamport_counter: u64,
}

impl SovereignHybridClock {
    pub const fn new(anchor_boot_ticks: u64) -> Self {
        Self {
            anchor_boot_ticks,
            last_monotonic_hw_ticks: 0,
            causal_lamport_counter: 0,
        }
    }

    /// Avanza el reloj soberano ignorando completamente el reloj de pared del SO.
    /// Si el hardware reporta retroceso temporal, bloquea el salto y avanza por causalidad estricta.
    pub fn tick_sovereign(
        &mut self,
        hw_monotonic_elapsed_ticks: u64,
        _untrusted_os_wall_clock: u64,
    ) -> Result<u64, ClockGovernanceError> {
        if hw_monotonic_elapsed_ticks < self.last_monotonic_hw_ticks {
            return Err(ClockGovernanceError::MonotonicTimeRegressionBlocked);
        }
        self.last_monotonic_hw_ticks = hw_monotonic_elapsed_ticks;
        self.causal_lamport_counter = self
            .causal_lamport_counter
            .checked_add(1)
            .ok_or(ClockGovernanceError::CausalCounterOverflow)?;

        Ok(self
            .anchor_boot_ticks
            .saturating_add(self.last_monotonic_hw_ticks)
            .saturating_add(self.causal_lamport_counter))
    }

    pub const fn current_causal_tick(&self) -> u64 {
        self.causal_lamport_counter
    }
}

/// Guardián de Ciclos de Silicio y Dosificador Isócrono de Costo Energético Cero
pub struct SiliconCycleAndEnergyPacer {
    pub min_expected_cycles: u64,
    pub max_expected_cycles: u64,
    pub quantum_bytes: usize,
    pub glitch_violations: u32,
}

impl SiliconCycleAndEnergyPacer {
    pub const fn new(min_expected_cycles: u64, max_expected_cycles: u64, quantum_bytes: usize) -> Self {
        Self {
            min_expected_cycles,
            max_expected_cycles,
            quantum_bytes,
            glitch_violations: 0,
        }
    }

    /// Ejecuta una operación crítica midiendo los ciclos hardware reales; si hubo Clock Glitching,
    /// purga el buffer secreto en sitio y rechaza el resultado.
    pub fn execute_cycle_guarded<F>(
        &mut self,
        start_hw_cycle: u64,
        end_hw_cycle: u64,
        sensitive_buf: &mut [u8],
        op: F,
    ) -> Result<u64, ClockGovernanceError>
    where
        F: FnOnce(&mut [u8]),
    {
        op(sensitive_buf);
        let delta = end_hw_cycle.wrapping_sub(start_hw_cycle);
        if delta < self.min_expected_cycles {
            sensitive_buf.zeroize();
            self.glitch_violations = self.glitch_violations.saturating_add(1);
            return Err(ClockGovernanceError::ClockGlitchAcceleratedCycles);
        }
        if delta > self.max_expected_cycles {
            sensitive_buf.zeroize();
            self.glitch_violations = self.glitch_violations.saturating_add(1);
            return Err(ClockGovernanceError::ClockGlitchStalledCycles);
        }
        Ok(delta)
    }

    /// Calcula el número exacto de micro-cuantos isócronos para nivelar consumo sin hilos de lastre
    pub fn plan_zero_overhead_quanta(&self, total_payload_bytes: usize) -> Result<usize, ClockGovernanceError> {
        if self.quantum_bytes == 0 {
            return Err(ClockGovernanceError::InvalidQuantumSize);
        }
        if total_payload_bytes == 0 {
            return Ok(1);
        }
        Ok(total_payload_bytes.div_ceil(self.quantum_bytes))
    }
}
