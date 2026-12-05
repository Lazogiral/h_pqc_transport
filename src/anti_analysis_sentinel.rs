//! Ejecucion Anti-Analisis: Deteccion de Debugger y Volcado de Memoria (V30.0.0 - Capa 3)
use crate::ram_sentinel::ColdBootRamSentinel;
use std::fs;

pub struct HostileEnvironmentReport {
    pub debugger_attached: bool,
    pub memory_scraper_detected: bool,
}

impl HostileEnvironmentReport {
    pub fn probe_live_system(simulated_hostile_tamper: bool) -> Self {
        let mut debugger_attached = simulated_hostile_tamper;
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(val) = line.strip_prefix("TracerPid:") {
                    if val.trim().parse::<u32>().unwrap_or(0) != 0 { debugger_attached = true; }
                }
            }
        }
        Self { debugger_attached, memory_scraper_detected: simulated_hostile_tamper }
    }

    pub fn enforce_timid_execution(&self, sentinel: &mut ColdBootRamSentinel) -> Result<(), &'static str> {
        if self.debugger_attached || self.memory_scraper_detected {
            sentinel.emergency_purge_ram_key();
            return Err("ERR_ENTORNO_HOSTIL_DEBUGGER_DETECTADO_RAM_DESTRUIDA");
        }
        Ok(())
    }
}
