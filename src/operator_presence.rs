//! Interruptor Continuo de Presencia del Operador y Anti-Coaccion (V27.0.0 - Punto Ciego 5)
//! Purga automaticamente el centinela de RAM si vence el pulso de presencia o se ingresa pulso de coaccion.

use crate::ram_sentinel::ColdBootRamSentinel;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub struct OperatorPresenceWatchdog {
    normal_pulse_token: [u8; 16],
    duress_pulse_token: [u8; 16],
    max_silence: Duration,
    last_verified_pulse: Instant,
    pub locked_down: bool,
}

impl OperatorPresenceWatchdog {
    pub fn new(normal_pulse_token: [u8; 16], duress_pulse_token: [u8; 16], max_silence: Duration) -> Self {
        Self {
            normal_pulse_token,
            duress_pulse_token,
            max_silence,
            last_verified_pulse: Instant::now(),
            locked_down: false,
        }
    }

    /// Evalua presencia continua o senal silenciosa de coaccion; purga RAM si hay peligro
    pub fn verify_presence_or_purge(
        &mut self,
        submitted_token: Option<&[u8; 16]>,
        sentinel: &mut ColdBootRamSentinel,
    ) -> Result<(), &'static str> {
        if self.locked_down {
            sentinel.emergency_purge_ram_key();
            return Err("ERR_OPERATOR_PRESENCE_LOCKED_DOWN");
        }
        if self.last_verified_pulse.elapsed() > self.max_silence {
            self.locked_down = true;
            sentinel.emergency_purge_ram_key();
            return Err("ERR_OPERATOR_DEADMAN_TIMEOUT_RAM_PURGED");
        }
        if let Some(tok) = submitted_token {
            if tok.ct_eq(&self.duress_pulse_token).unwrap_u8() == 1 {
                self.locked_down = true;
                sentinel.emergency_purge_ram_key();
                return Err("ERR_SILENT_DURESS_TRIGGERED_RAM_PURGED");
            }
            if tok.ct_eq(&self.normal_pulse_token).unwrap_u8() == 1 {
                self.last_verified_pulse = Instant::now();
                return Ok(());
            }
            self.locked_down = true;
            sentinel.emergency_purge_ram_key();
            return Err("ERR_INVALID_PRESENCE_TOKEN_RAM_PURGED");
        }
        Ok(())
    }
}
