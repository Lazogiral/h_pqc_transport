//! Controlador LPI/LPD Multi-Banda Ortogonal, Potencia Mínima Adaptativa y Resiliencia Anti-Saturación RF
//! Opera sobre bandas UHF (433 MHz), ISM (915 MHz), Banda S (2.4 GHz) y Respaldo Óptico (FSO).

use crate::blackout_dtn_buffer::BlackoutDtnVault;
use crate::pqc_fhss_coordinator::PqcFhssFrequencyHopper;
use std::time::Duration;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalMediumBand {
    Uhf433MhzLongRange,
    Ism915MhzChirpSpread,
    SBand2400MhzAgile,
    FreeSpaceOpticalLaserFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandTelemetrySample {
    pub band: PhysicalMediumBand,
    pub noise_floor_dbm: i16,
    pub packet_loss_pct: u8,
    pub observed_snr_db: i16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpiTransmissionDirective {
    pub selected_band: PhysicalMediumBand,
    pub carrier_freq_khz: u64,
    pub tx_power_mw: u16,
    pub emcon_hold_in_dtn: bool,
}

pub struct MultiBandLpiGuardian {
    hopper_433: PqcFhssFrequencyHopper,
    hopper_915: PqcFhssFrequencyHopper,
    hopper_2400: PqcFhssFrequencyHopper,
    jammed_frequencies_khz: Vec<u64>,
    pub current_band: PhysicalMediumBand,
    pub min_tx_power_mw: u16,
    pub max_tx_power_mw: u16,
}

impl Drop for MultiBandLpiGuardian {
    fn drop(&mut self) {
        self.jammed_frequencies_khz.zeroize();
    }
}

impl MultiBandLpiGuardian {
    pub fn new(transec_seed: [u8; 32]) -> Self {
        Self {
            hopper_433: PqcFhssFrequencyHopper::new(transec_seed, 433_050, 64),
            hopper_915: PqcFhssFrequencyHopper::new(transec_seed, 915_000, 128),
            hopper_2400: PqcFhssFrequencyHopper::new(transec_seed, 2_402_000, 80),
            jammed_frequencies_khz: Vec::with_capacity(64),
            current_band: PhysicalMediumBand::Ism915MhzChirpSpread,
            min_tx_power_mw: 1,
            max_tx_power_mw: 250,
        }
    }

    /// Calcula la potencia LPI mínima necesaria (1 mW .. 250 mW) para quedar bajo el umbral de intercepción lejano
    pub fn compute_lpi_minimum_power_mw(&self, observed_snr_db: i16) -> u16 {
        if observed_snr_db >= 18 {
            self.min_tx_power_mw // 1 mW: invisible más allá del enlace directo
        } else if observed_snr_db >= 10 {
            10
        } else if observed_snr_db >= 4 {
            50
        } else {
            self.max_tx_power_mw
        }
    }

    pub fn blacklist_jammed_carrier(&mut self, freq_khz: u64) {
        if !self.jammed_frequencies_khz.contains(&freq_khz) {
            if self.jammed_frequencies_khz.len() >= 64 {
                self.jammed_frequencies_khz.remove(0);
            }
            self.jammed_frequencies_khz.push(freq_khz);
        }
    }

    fn resolve_clean_freq_for_band(
        &self,
        band: PhysicalMediumBand,
        slot: u64,
    ) -> Result<u64, &'static str> {
        match band {
            PhysicalMediumBand::Uhf433MhzLongRange => {
                let win = self
                    .hopper_433
                    .adaptive_clean_channel_window(slot, &self.jammed_frequencies_khz)?;
                Ok(win[1])
            }
            PhysicalMediumBand::Ism915MhzChirpSpread => {
                let win = self
                    .hopper_915
                    .adaptive_clean_channel_window(slot, &self.jammed_frequencies_khz)?;
                Ok(win[1])
            }
            PhysicalMediumBand::SBand2400MhzAgile => {
                let win = self
                    .hopper_2400
                    .adaptive_clean_channel_window(slot, &self.jammed_frequencies_khz)?;
                Ok(win[1])
            }
            PhysicalMediumBand::FreeSpaceOpticalLaserFallback => Ok(0),
        }
    }

    /// Evalúa las 3 bandas RF + respaldo óptico; si hay saturación electromagnética total,
    /// guarda el mensaje en el buffer DTN cifrado bajo silencio absoluto (EMCON).
    pub fn select_stealth_channel_or_emcon_hold(
        &mut self,
        slot: u64,
        band_reports: &[BandTelemetrySample],
        priority: u8,
        classified_frame: &[u8],
        dtn_vault: &mut BlackoutDtnVault,
    ) -> Result<LpiTransmissionDirective, &'static str> {
        let mut best_candidate: Option<(PhysicalMediumBand, i16, u8)> = None;

        for report in band_reports {
            let is_saturated = report.noise_floor_dbm > -75 || report.packet_loss_pct >= 45;
            if is_saturated {
                if let Ok(bad_freq) = self.resolve_clean_freq_for_band(report.band, slot) {
                    if bad_freq > 0 {
                        self.blacklist_jammed_carrier(bad_freq);
                    }
                }
                continue;
            }
            match best_candidate {
                None => best_candidate = Some((report.band, report.observed_snr_db, report.packet_loss_pct)),
                Some((_, best_snr, best_loss)) => {
                    if report.packet_loss_pct < best_loss
                        || (report.packet_loss_pct == best_loss && report.observed_snr_db > best_snr)
                    {
                        best_candidate =
                            Some((report.band, report.observed_snr_db, report.packet_loss_pct));
                    }
                }
            }
        }

        if let Some((chosen_band, snr_db, _)) = best_candidate {
            self.current_band = chosen_band;
            let freq_khz = self.resolve_clean_freq_for_band(chosen_band, slot)?;
            let power_mw = self.compute_lpi_minimum_power_mw(snr_db);
            return Ok(LpiTransmissionDirective {
                selected_band: chosen_band,
                carrier_freq_khz: freq_khz,
                tx_power_mw: power_mw,
                emcon_hold_in_dtn: false,
            });
        }

        // Saturación total en todas las bandas: silencio RF absoluto (0 mW) y almacenamiento DTN
        dtn_vault.enqueue_during_jamming(priority, Duration::from_secs(300), classified_frame)?;
        Ok(LpiTransmissionDirective {
            selected_band: self.current_band,
            carrier_freq_khz: 0,
            tx_power_mw: 0,
            emcon_hold_in_dtn: true,
        })
    }
}
