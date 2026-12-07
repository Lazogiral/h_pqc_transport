//! Cold-Boot Voltage Drop Detection + Signed Hardware Execution Triggers (V44.0.0)
//! Convierte el hardware de "Sujeto" a "Objeto":
//! - Borrado selectivo de claves volatiles ante brownout (2900..3134 mV).
//! - Quema total de RAM ante corte Cold-Boot (< 2900 mV) o pico Glitching (> 3465 mV).
//! - Estrangulador de flujo: el hardware solo ejecuta disparadores firmados por el Control Plane.

use hkdf::hmac::{Hmac, Mac};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type HmacSha384 = Hmac<Sha384>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerIntegrityState {
    Nominal,
    SentrySelectiveVolatilePurge,
    CriticalFullRamBurned,
}

#[derive(Zeroize)]
#[zeroize(drop)]
pub struct VoltageProtectedRamVault {
    pub master_identity_key: [u8; 32],
    pub volatile_session_key: [u8; 32],
    pub volatile_purged: bool,
    pub full_burn_triggered: bool,
}

impl VoltageProtectedRamVault {
    pub fn new(master_identity_key: [u8; 32], volatile_session_key: [u8; 32]) -> Self {
        Self {
            master_identity_key,
            volatile_session_key,
            volatile_purged: false,
            full_burn_triggered: false,
        }
    }

    /// Evalua el sensor analogico VDD (en milivoltios) y ejecuta borrado selectivo o quema total
    pub fn evaluate_voltage_rail_mv(&mut self, vdd_mv: u16) -> PowerIntegrityState {
        if self.full_burn_triggered || vdd_mv < 2900 || vdd_mv > 3465 {
            self.master_identity_key.zeroize();
            self.volatile_session_key.zeroize();
            self.volatile_purged = true;
            self.full_burn_triggered = true;
            return PowerIntegrityState::CriticalFullRamBurned;
        }
        if vdd_mv < 3135 {
            // Caida moderada: borrado selectivo de clave volatil manteniendo identidad raiz en standby
            self.volatile_session_key.zeroize();
            self.volatile_purged = true;
            return PowerIntegrityState::SentrySelectiveVolatilePurge;
        }
        PowerIntegrityState::Nominal
    }
}

pub struct SignedHardwareTrigger {
    pub seq: u64,
    pub opcode: u16,
    pub allowed_addr_start: u64,
    pub allowed_addr_end: u64,
    pub control_plane_mac: [u8; 48],
}

/// Estrangulador de flujo: el hardware esclavo nunca inicia acciones por su cuenta
pub struct HardwareSlaveTriggerGate {
    control_plane_key: [u8; 32],
    last_seq: u64,
}

impl HardwareSlaveTriggerGate {
    pub fn new(control_plane_key: [u8; 32]) -> Self {
        Self { control_plane_key, last_seq: 0 }
    }

    pub fn mint_signed_trigger(
        &self,
        seq: u64,
        opcode: u16,
        allowed_addr_start: u64,
        allowed_addr_end: u64,
    ) -> SignedHardwareTrigger {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.control_plane_key).unwrap();
        mac.update(&seq.to_be_bytes());
        mac.update(&opcode.to_be_bytes());
        mac.update(&allowed_addr_start.to_be_bytes());
        mac.update(&allowed_addr_end.to_be_bytes());
        let mut out = [0u8; 48];
        out.copy_from_slice(&mac.finalize().into_bytes());
        SignedHardwareTrigger { seq, opcode, allowed_addr_start, allowed_addr_end, control_plane_mac: out }
    }

    /// Valida antes de permitir al silicio ejecutar una instruccion o tocar memoria
    pub fn authorize_slave_execution(
        &mut self,
        trigger: Option<&SignedHardwareTrigger>,
        requested_opcode: u16,
        requested_addr: u64,
        vault: &mut VoltageProtectedRamVault,
    ) -> Result<(), &'static str> {
        let trig = match trigger {
            Some(t) => t,
            None => {
                // El hardware intento actuar sin disparador del Control Plane -> quema inmediata
                vault.evaluate_voltage_rail_mv(0);
                return Err("ERR_UNSOLICITED_HARDWARE_ACTION_WITHOUT_SIGNED_TRIGGER_RAM_BURNED");
            }
        };

        if trig.seq <= self.last_seq || trig.opcode != requested_opcode
            || requested_addr < trig.allowed_addr_start || requested_addr > trig.allowed_addr_end
        {
            vault.evaluate_voltage_rail_mv(0);
            return Err("ERR_HARDWARE_OUT_OF_BOUNDS_OR_REPLAY_TRIGGER_RAM_BURNED");
        }

        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.control_plane_key).unwrap();
        mac.update(&trig.seq.to_be_bytes());
        mac.update(&trig.opcode.to_be_bytes());
        mac.update(&trig.allowed_addr_start.to_be_bytes());
        mac.update(&trig.allowed_addr_end.to_be_bytes());
        let expected = mac.finalize().into_bytes();

        if expected.as_slice().ct_eq(&trig.control_plane_mac).unwrap_u8() != 1 {
            vault.evaluate_voltage_rail_mv(0);
            return Err("ERR_FORGED_HARDWARE_TRIGGER_SIGNATURE_RAM_BURNED");
        }

        self.last_seq = trig.seq;
        Ok(())
    }
}
