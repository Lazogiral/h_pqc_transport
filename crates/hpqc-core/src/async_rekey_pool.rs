//! Reserva Pre-Computada de Re-Keying y Escudo Anti-Inundación Térmica (V26.0.0)
//! Evita latencia crítica en Cortex-M4/RISC-V y bloquea ataques DoS de re-keying continuo.

use crate::cycle_pacer::ThermalVoltageGuard;
use zeroize::Zeroize;

pub const EPHEMERAL_POOL_SLOTS: usize = 2;

pub struct PrecomputedRekeySlot {
    pub valid: bool,
    pub seed_material: [u8; 32],
}

impl Drop for PrecomputedRekeySlot {
    fn drop(&mut self) {
        self.seed_material.zeroize();
        self.valid = false;
    }
}

pub struct BoundedRekeyScheduler {
    slots: [PrecomputedRekeySlot; EPHEMERAL_POOL_SLOTS],
    last_rekey_cycle: u64,
    min_cycles_between_rekeys: u64,
}

impl BoundedRekeyScheduler {
    pub const fn new(min_cycles_between_rekeys: u64) -> Self {
        Self {
            slots: [
                PrecomputedRekeySlot { valid: false, seed_material: [0u8; 32] },
                PrecomputedRekeySlot { valid: false, seed_material: [0u8; 32] },
            ],
            last_rekey_cycle: 0,
            min_cycles_between_rekeys,
        }
    }

    /// Pre-calcula material de rotación solo cuando voltaje y temperatura son nominales
    pub fn prefill_idle_slot(
        &mut self,
        guard: &ThermalVoltageGuard,
        current_mv: u32,
        current_temp_c: i16,
        entropy_seed: [u8; 32],
    ) -> Result<usize, &'static str> {
        if !guard.is_safe_for_heavy_pqc_rekey(current_mv, current_temp_c) {
            return Err("ERR_DEFERRED_REKEY_THERMAL_OR_BROWNOUT");
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.valid {
                slot.seed_material = entropy_seed;
                slot.valid = true;
                return Ok(idx);
            }
        }
        Err("ERR_REKEY_POOL_FULL")
    }

    /// Consume una clave pre-computada en O(1) respetando el límite anti-DoS térmico
    pub fn consume_precomputed_rekey(&mut self, current_cycle: u64) -> Result<[u8; 32], &'static str> {
        if self.last_rekey_cycle > 0
            && current_cycle.saturating_sub(self.last_rekey_cycle) < self.min_cycles_between_rekeys
        {
            return Err("ERR_REKEY_FLOOD_RATE_LIMITED");
        }
        for slot in self.slots.iter_mut() {
            if slot.valid {
                let out = slot.seed_material;
                slot.seed_material.zeroize();
                slot.valid = false;
                self.last_rekey_cycle = current_cycle;
                return Ok(out);
            }
        }
        Err("ERR_NO_PRECOMPUTED_REKEY_AVAILABLE")
    }
}
