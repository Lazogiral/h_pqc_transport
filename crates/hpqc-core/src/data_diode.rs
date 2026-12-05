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

impl HardwareDataDiode {
    /// Calcula huella de integridad FNV-1a 64-bit para detectar ruido electromagnetico en pista PCB
    pub fn fnv1a_64_checksum(seq: u64, data: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in seq.to_be_bytes().iter().chain(data.iter()) {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }

    /// Transfiere trama unidireccional sellada con [seq: 8B | checksum: 8B | payload]
    pub fn transfer_framed_unidirectional(
        &mut self,
        direction: DiodeBusDirection,
        chassis_tamper_detected: bool,
        tx_seq: u64,
        payload: &[u8],
        out_bus: &mut [u8],
    ) -> Result<usize, &'static str> {
        let total = 16usize.checked_add(payload.len()).ok_or("ERR_DIODE_LEN_OVERFLOW")?;
        if total > out_bus.len() {
            return Err("ERR_DIODE_BUS_OVERFLOW");
        }
        let mut tmp = [0u8; 256];
        if total > tmp.len() {
            return Err("ERR_DIODE_FRAME_TOO_LARGE");
        }
        let csum = Self::fnv1a_64_checksum(tx_seq, payload);
        tmp[..8].copy_from_slice(&tx_seq.to_be_bytes());
        tmp[8..16].copy_from_slice(&csum.to_be_bytes());
        tmp[16..total].copy_from_slice(payload);
        self.transfer_unidirectional(direction, chassis_tamper_detected, &tmp[..total], out_bus)
    }
}
