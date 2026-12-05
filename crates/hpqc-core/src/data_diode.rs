//! Silicio Soberano RISC-V y Diodo de Datos Unidireccional #![no_std] (V35.0.0)
//! Bloquea arquitecturas cerradas (Intel ME / AMD PSP) e impide escritura inversa Red -> Control de Vuelo.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiliconIsaArchitecture {
    RiscV64OpenSource,
    ArmCortexMHardened,
    X86ClosedMePsp,
}

pub fn enforce_open_silicon_policy(
    isa: SiliconIsaArchitecture,
    has_hidden_management_engine: bool,
) -> Result<(), &'static str> {
    if has_hidden_management_engine || isa == SiliconIsaArchitecture::X86ClosedMePsp {
        return Err("ERR_CLOSED_SILICON_BACKDOOR_ME_PSP_FORBIDDEN");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiodeBusDirection {
    FlightControlToCommsTx,
    CommsRxToFlightControlReverse,
}

pub struct HardwareDataDiode {
    pub reverse_intrusion_attempts: u32,
    pub electrical_zeroize_triggered: bool,
}

impl HardwareDataDiode {
    pub const fn new() -> Self {
        Self { reverse_intrusion_attempts: 0, electrical_zeroize_triggered: false }
    }

    /// Transfiere telemetria unidireccionalmente; cualquier intento inverso dispara alarma y bloqueo
    pub fn transfer_unidirectional(
        &mut self,
        direction: DiodeBusDirection,
        chassis_tamper_detected: bool,
        payload: &[u8],
        out_bus: &mut [u8],
    ) -> Result<usize, &'static str> {
        if chassis_tamper_detected {
            self.electrical_zeroize_triggered = true;
            for b in out_bus.iter_mut() { *b = 0; }
            return Err("ERR_CHASSIS_BREACH_ELECTRICAL_ZEROIZE_FIRED");
        }
        if direction == DiodeBusDirection::CommsRxToFlightControlReverse {
            self.reverse_intrusion_attempts = self.reverse_intrusion_attempts.saturating_add(1);
            return Err("ERR_DATA_DIODE_REVERSE_WRITE_PHYSICALLY_BLOCKED");
        }
        if payload.len() > out_bus.len() {
            return Err("ERR_DIODE_BUS_OVERFLOW");
        }
        out_bus[..payload.len()].copy_from_slice(payload);
        Ok(payload.len())
    }
}
