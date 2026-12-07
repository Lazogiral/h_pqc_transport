//! Orquestador Resiliente Anti-Falso-Positivo (V43.0.0)
//! Evita la auto-purga por picos electricos transitorios mediante:
//! 1. Histeresis 3-de-5 por chip (descarta glitches aislados).
//! 2. Cuarentena individual de chip + conmutacion automatica al par sano 2-de-3.
//! 3. Purga global unicamente si caen >= 2 chips o hay testigo matematico invalido.
//! 4. Doble registro complementario (val, !val) para proteger al propio coordinador SW.

use crate::ram_sentinel::ColdBootRamSentinel;
use crate::silicon_traitor_shield::{execute_anti_traitor_pipeline, IsolatedHardwareChip};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ShadowProtectedByte {
    val: u8,
    inv: u8,
}

impl ShadowProtectedByte {
    pub fn new(v: u8) -> Self {
        Self { val: v, inv: !v }
    }
    pub fn read_verified(&self) -> Result<u8, &'static str> {
        if (self.val ^ self.inv) != 0xFF {
            return Err("ERR_ORCHESTRATOR_STATE_BITFLIP_DETECTED");
        }
        Ok(self.val)
    }
    pub fn write(&mut self, v: u8) {
        self.val = v;
        self.inv = !v;
    }
}

pub struct ChipHealthTracker {
    /// Ventana deslizante de los ultimos 5 eventos (bitmask de 5 bits: 1 = exceso latencia)
    window_5: ShadowProtectedByte,
    quarantined: ShadowProtectedByte,
}

impl ChipHealthTracker {
    pub fn new() -> Self {
        Self {
            window_5: ShadowProtectedByte::new(0),
            quarantined: ShadowProtectedByte::new(0),
        }
    }

    pub fn is_quarantined(&self) -> Result<bool, &'static str> {
        Ok(self.quarantined.read_verified()? != 0)
    }

    /// Registra una medicion de latencia: solo pone en cuarentena al chip si >= 3 de los ultimos 5 superan el umbral
    pub fn record_latency_sample(&mut self, exceeded: bool) -> Result<bool, &'static str> {
        let prev = self.window_5.read_verified()?;
        let next = ((prev << 1) | (if exceeded { 1 } else { 0 })) & 0b0001_1111;
        self.window_5.write(next);
        if next.count_ones() >= 3 {
            self.quarantined.write(1);
        }
        self.is_quarantined()
    }
}

/// Coordina un cluster de 3 chips heterogeneos manteniendo disponibilidad continua ante glitches electricos
pub struct ResilientThreeChipCoordinator {
    pub trackers: [ChipHealthTracker; 3],
    pub max_latency: Duration,
}

impl ResilientThreeChipCoordinator {
    pub fn new(max_latency: Duration) -> Self {
        Self {
            trackers: [ChipHealthTracker::new(), ChipHealthTracker::new(), ChipHealthTracker::new()],
            max_latency,
        }
    }

    /// Ejecuta la operacion seleccionando automaticamente 2 chips sanos del cluster 2-de-3.
    /// Si un chip sufre un pico aislado, lo reintenta/aisla sin purgar la RAM de mision.
    pub fn execute_with_availability_failover(
        &mut self,
        plaintext_input: &[u8; 32],
        chips: [&IsolatedHardwareChip; 3],
        witness_keys: [&[u8; 32]; 3],
        sentinel: &mut ColdBootRamSentinel,
    ) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        for _intento in 0..4 {
            // Seleccionar los dos primeros chips no cuarentenados
            let mut sanos = Vec::with_capacity(2);
            for idx in 0..3 {
                if !self.trackers[idx].is_quarantined()? {
                    sanos.push(idx);
                    if sanos.len() == 2 { break; }
                }
            }

            // Si caen >= 2 chips simultaneamente -> compromiso fisico confirmado -> purga global
            if sanos.len() < 2 {
                sentinel.emergency_purge_ram_key();
                return Err("ERR_QUORUM_LOST_MULTI_CHIP_COMPROMISE_RAM_PURGED");
            }

            let (i0, i1) = (sanos[0], sanos[1]);
            // Verificar latencia individual antes de comprometer la mision
            let d0_excedida = chips[i0].simulated_mitm_delay > self.max_latency;
            let d1_excedida = chips[i1].simulated_mitm_delay > self.max_latency;

            if d0_excedida || d1_excedida {
                if d0_excedida { self.trackers[i0].record_latency_sample(true)?; }
                if d1_excedida { self.trackers[i1].record_latency_sample(true)?; }
                // No purgar RAM: reintentar con el siguiente par sano o tras descartar glitch transitorio
                continue;
            }

            self.trackers[i0].record_latency_sample(false)?;
            self.trackers[i1].record_latency_sample(false)?;

            return execute_anti_traitor_pipeline(
                plaintext_input,
                [chips[i0], chips[i1]],
                [witness_keys[i0], witness_keys[i1]],
                self.max_latency,
                sentinel,
            );
        }

        // Tras agotar intentos por inestabilidad electrica extrema -> comprobar quorum restante
        let vivos = (0..3).filter(|&i| !self.trackers[i].is_quarantined().unwrap_or(true)).count();
        if vivos < 2 {
            sentinel.emergency_purge_ram_key();
            Err("ERR_QUORUM_LOST_MULTI_CHIP_COMPROMISE_RAM_PURGED")
        } else {
            Err("ERR_TRANSIENT_ELECTRICAL_GLITCH_RETRY_LATER_RAM_PRESERVED")
        }
    }
}
