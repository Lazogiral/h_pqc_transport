//! Canario de Hardware: Sensores de Fotones, Temperatura y Voltaje con Quema de eFuses (Capa B, V37.0.0)

pub struct HardwareCanaryTelemetry {
    pub photons_detected: u32,
    pub temperature_celsius: i16,
    pub core_voltage_mv: u16,
}

pub struct SiliconEfuseCanaryGuard {
    pub efuse_burned_irreversible: bool,
    pub trigger_reason: Option<&'static str>,
}

impl SiliconEfuseCanaryGuard {
    pub const fn new() -> Self {
        Self { efuse_burned_irreversible: false, trigger_reason: None }
    }

    /// Evalua sensores fisicos del encapsulado HSM; un solo foton dispara quema destructiva de silicio
    pub fn evaluate_sensors(&mut self, tele: &HardwareCanaryTelemetry) -> Result<(), &'static str> {
        if self.efuse_burned_irreversible {
            return Err("ERR_EFUSE_CELL_ALREADY_BURNED");
        }
        if tele.photons_detected > 0 {
            self.efuse_burned_irreversible = true;
            self.trigger_reason = Some("ERR_PHOTONIC_INTRUSION_EFUSE_CAPACITOR_FIRED");
            return Err("ERR_PHOTONIC_INTRUSION_EFUSE_CAPACITOR_FIRED");
        }
        if tele.temperature_celsius < -40 || tele.temperature_celsius > 85 {
            self.efuse_burned_irreversible = true;
            self.trigger_reason = Some("ERR_THERMAL_TAMPER_EFUSE_CAPACITOR_FIRED");
            return Err("ERR_THERMAL_TAMPER_EFUSE_CAPACITOR_FIRED");
        }
        if tele.core_voltage_mv < 2800 || tele.core_voltage_mv > 3600 {
            self.efuse_burned_irreversible = true;
            self.trigger_reason = Some("ERR_VOLTAGE_GLITCH_EFUSE_CAPACITOR_FIRED");
            return Err("ERR_VOLTAGE_GLITCH_EFUSE_CAPACITOR_FIRED");
        }
        Ok(())
    }
}

impl SiliconEfuseCanaryGuard {
    /// Aniquilacion acoplada: si salta el sensor fotonico/termico/voltaje, quema el eFuse
    /// Y destruye en el mismo instante la llave de registros del controlador TME.
    pub fn evaluate_and_annihilate_coupled_tme(
        &mut self,
        tele: &HardwareCanaryTelemetry,
        tme_ctrl: &mut crate::tme_ram_encryption::TmeMemoryController,
    ) -> Result<(), &'static str> {
        if let Err(reason) = self.evaluate_sensors(tele) {
            zeroize::Zeroize::zeroize(tme_ctrl);
            return Err(reason);
        }
        Ok(())
    }
}
