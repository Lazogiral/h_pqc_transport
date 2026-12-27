//! Gestor de Supervivencia sin Red Eléctrica y Contingencia Extrema (HPQC-NEXUS V124.0.0)
//! Adapta el ciclo de trabajo RF, la banda de menor consumo y la hibernación criptográfica
//! según el estado de carga de batería (LiFePO4), aporte solar y temperatura ambiente.

use crate::lpi_multiband_guardian::PhysicalMediumBand;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnergyAutonomyTier {
    NominalSolarActive,
    TacticalPowerSave,
    DeepSleepBeaconBurst,
    CriticalPreBlackoutVault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerSourceTelemetry {
    pub battery_soc_pct: u8,
    pub solar_harvest_mw: u16,
    pub hand_crank_or_thermo_mw: u16,
    pub ambient_temp_c: i16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurvivalEnergySchedule {
    pub tier: EnergyAutonomyTier,
    pub preferred_band: PhysicalMediumBand,
    pub max_tx_power_mw: u16,
    pub wake_interval_secs: u64,
    pub allow_heavy_pqc_rekey: bool,
    pub flush_and_zeroize_ram_now: bool,
}

pub struct OffGridSurvivalGovernor {
    pub current_tier: EnergyAutonomyTier,
    pub total_blackout_hibernations: u64,
}

impl OffGridSurvivalGovernor {
    pub const fn new() -> Self {
        Self {
            current_tier: EnergyAutonomyTier::NominalSolarActive,
            total_blackout_hibernations: 0,
        }
    }

    /// Evalúa fuentes de energía autónomas (batería + solar + manivela/termoeléctrico)
    /// y define el plan de supervivencia de comunicaciones sin red eléctrica.
    pub fn evaluate_autonomy_schedule(
        &mut self,
        tele: &PowerSourceTelemetry,
    ) -> SurvivalEnergySchedule {
        let external_generation_mw = tele
            .solar_harvest_mw
            .saturating_add(tele.hand_crank_or_thermo_mw);

        // Si el frío extremo (< -15 °C) degrada la química de la batería, aplicar margen conservador
        let effective_soc = if tele.ambient_temp_c < -15 {
            tele.battery_soc_pct.saturating_sub(5)
        } else {
            tele.battery_soc_pct
        };

        if effective_soc < 5 && external_generation_mw < 50 {
            self.current_tier = EnergyAutonomyTier::CriticalPreBlackoutVault;
            self.total_blackout_hibernations = self.total_blackout_hibernations.saturating_add(1);
            return SurvivalEnergySchedule {
                tier: EnergyAutonomyTier::CriticalPreBlackoutVault,
                preferred_band: PhysicalMediumBand::Uhf433MhzLongRange,
                max_tx_power_mw: 0,
                wake_interval_secs: 900,
                allow_heavy_pqc_rekey: false,
                flush_and_zeroize_ram_now: true,
            };
        }

        if effective_soc < 20 && external_generation_mw < 150 {
            self.current_tier = EnergyAutonomyTier::DeepSleepBeaconBurst;
            return SurvivalEnergySchedule {
                tier: EnergyAutonomyTier::DeepSleepBeaconBurst,
                preferred_band: PhysicalMediumBand::Uhf433MhzLongRange,
                max_tx_power_mw: 5,
                wake_interval_secs: 300, // 1 ráfaga corta cada 5 minutos
                allow_heavy_pqc_rekey: false,
                flush_and_zeroize_ram_now: false,
            };
        }

        if effective_soc < 50 && external_generation_mw < 500 {
            self.current_tier = EnergyAutonomyTier::TacticalPowerSave;
            return SurvivalEnergySchedule {
                tier: EnergyAutonomyTier::TacticalPowerSave,
                preferred_band: PhysicalMediumBand::Uhf433MhzLongRange,
                max_tx_power_mw: 15,
                wake_interval_secs: 30,
                allow_heavy_pqc_rekey: false,
                flush_and_zeroize_ram_now: false,
            };
        }

        self.current_tier = EnergyAutonomyTier::NominalSolarActive;
        SurvivalEnergySchedule {
            tier: EnergyAutonomyTier::NominalSolarActive,
            preferred_band: PhysicalMediumBand::Ism915MhzChirpSpread,
            max_tx_power_mw: 100,
            wake_interval_secs: 1,
            allow_heavy_pqc_rekey: true,
            flush_and_zeroize_ram_now: false,
        }
    }
}
