//! Contrato Binario Inmutable UART / FPGA (HPQC-NEXUS V107.0.0)
//! Alineado bit a bit con el motor MAC hardware ARX-64 con dominio de longitud
//! de `rtl_silicon/hpqc_frame_parser_fsm.v` y limpieza volatil de subclaves.

use crate::perimeter_lockdown::PerimeterAntiReplayGate;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const FRAME_START: [u8; 2] = [0xA5, 0x5A];
pub const FRAME_END: [u8; 2] = [0x55, 0xAA];
pub const MAX_UART_PAYLOAD_BYTES: usize = 64;
pub const MAX_INTER_BYTE_TIMEOUT_TICKS: u32 = 50_000;

pub fn is_strict_production_opcode_allowed(opcode: u8) -> bool {
    matches!(opcode, 0x00 | 0x01 | 0x02 | 0x03 | 0x04 | 0xFF)
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpgaCommand {
    ProvisionSessionMacKey = 0x00,
    LoadEphemeralSeed = 0x01,
    ExecuteArx256Core = 0x02,
    VerifyAntiReplaySeq = 0x03,
    QuerySensorTelemetry = 0x04,
    EmergencyZeroizePurge = 0xFF,
}

impl FpgaCommand {
    pub fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            0x00 => Ok(Self::ProvisionSessionMacKey),
            0x01 => Ok(Self::LoadEphemeralSeed),
            0x02 => Ok(Self::ExecuteArx256Core),
            0x03 => Ok(Self::VerifyAntiReplaySeq),
            0x04 => Ok(Self::QuerySensorTelemetry),
            0xFF => Ok(Self::EmergencyZeroizePurge),
            _ => Err("ERR_FPGA_UNKNOWN_COMMAND_OPCODE"),
        }
    }
}

/// Convierte una clave MAC de sesion de 16 bytes al buffer de 32 bytes
/// alineado con el orden de carga little-endian en `hpqc_frame_parser_fsm.v`:
/// - `auth_key[0..8]`  -> `session_mac_key[63:0]`  (`mac_v1`, primeros 8 bytes en UART)
/// - `auth_key[8..16]` -> `session_mac_key[127:64]` (`mac_v0`, siguientes 8 bytes en UART)
pub fn session_mac_key_to_auth32(session_key_16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out[0..8].copy_from_slice(&session_key_16[0..8]);
    out[8..16].copy_from_slice(&session_key_16[8..16]);
    out
}

/// Absorbe los 32 bytes completos de `auth_key` en el estado inicial ARX-64.
/// Cuando `auth_key[16..32] == 0` (clave UART de 128 bits), preserva exactamente
/// `(v0 = auth_key[8..16], v1 = auth_key[0..8])` para paridad bit a bit con RTL.
#[inline]
pub fn init_arx64_key_words(auth_key: &[u8; 32]) -> (u64, u64) {
    let k_lo0 = u64::from_le_bytes(auth_key[0..8].try_into().unwrap());
    let k_hi0 = u64::from_le_bytes(auth_key[8..16].try_into().unwrap());
    let k_lo1 = u64::from_le_bytes(auth_key[16..24].try_into().unwrap());
    let k_hi1 = u64::from_le_bytes(auth_key[24..32].try_into().unwrap());

    let v0 = k_hi0 ^ k_hi1.rotate_left(17);
    let v1 = k_lo0 ^ k_lo1.rotate_left(29);
    (v0, v1)
}

/// Replica exacta bit a bit del acumulador MAC hardware ARX-64 en Verilog (`hpqc_frame_parser_fsm.v`)
/// con dominio de longitud explicito y limpieza volatil de registros de subclave al salir.
pub fn compute_fpga_hardware_arx64_mac(auth_key: &[u8; 32], header_and_payload: &[u8]) -> [u8; 8] {
    let (mut v0, mut v1) = init_arx64_key_words(auth_key);

    for &b in header_and_payload {
        let a0 = v0.wrapping_add(v1 ^ (b as u64));
        let b0 = v1.rotate_left(13) ^ a0;
        let a1 = a0.rotate_left(32).wrapping_add(b0);
        let b1 = b0.rotate_left(17) ^ a1;
        v0 = a1;
        v1 = b1;
    }

    let declared_len = header_and_payload.first().copied().unwrap_or(0) as u64;
    let fin_a = (v0 ^ declared_len).wrapping_add(v1);
    let fin_b = v1.rotate_left(21) ^ fin_a;
    let mac = fin_a.wrapping_add(fin_b) ^ fin_b.rotate_left(29);

    unsafe {
        core::ptr::write_volatile(&mut v0, 0);
        core::ptr::write_volatile(&mut v1, 0);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

    mac.to_be_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpgaUartFrame {
    pub command: FpgaCommand,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

impl FpgaUartFrame {
    pub fn encode_wire(&self, auth_key: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        if self.payload.len() > MAX_UART_PAYLOAD_BYTES {
            return Err("ERR_FPGA_FRAME_PAYLOAD_EXCEEDS_64_BYTES");
        }
        let mut wire = Vec::with_capacity(22 + self.payload.len());
        wire.extend_from_slice(&FRAME_START);
        wire.push(self.payload.len() as u8);
        wire.push(self.command as u8);
        wire.extend_from_slice(&self.sequence.to_be_bytes());
        wire.extend_from_slice(&self.payload);

        let mac = compute_fpga_hardware_arx64_mac(auth_key, &wire[2..]);
        wire.extend_from_slice(&mac);
        wire.extend_from_slice(&FRAME_END);
        Ok(wire)
    }

    pub fn decode_and_verify_wire(
        wire: &[u8],
        elapsed_inter_byte_ticks: u32,
        auth_key: &[u8; 32],
        replay_gate: &mut PerimeterAntiReplayGate,
    ) -> Result<Self, &'static str> {
        if elapsed_inter_byte_ticks > MAX_INTER_BYTE_TIMEOUT_TICKS {
            return Err("ERR_FPGA_UART_INTER_BYTE_TIMEOUT_FSM_RESET");
        }
        if wire.len() < 22 || wire.len() > 22 + MAX_UART_PAYLOAD_BYTES {
            return Err("ERR_FPGA_UART_INVALID_FRAME_BOUNDS");
        }
        if wire[0..2] != FRAME_START || wire[wire.len() - 2..] != FRAME_END {
            return Err("ERR_FPGA_UART_INVALID_DELIMITERS");
        }
        let declared_len = wire[2] as usize;
        if declared_len > MAX_UART_PAYLOAD_BYTES || wire.len() != 22 + declared_len {
            return Err("ERR_FPGA_UART_LENGTH_MISMATCH_BUFFER_GUARD");
        }
        let cmd = FpgaCommand::from_u8(wire[3])?;
        let seq = u64::from_be_bytes(wire[4..12].try_into().unwrap());
        let payload = wire[12..12 + declared_len].to_vec();
        let recv_chk = &wire[12 + declared_len..20 + declared_len];

        let expected_mac = compute_fpga_hardware_arx64_mac(auth_key, &wire[2..12 + declared_len]);
        if recv_chk.ct_eq(&expected_mac).unwrap_u8() != 1 {
            return Err("ERR_FPGA_UART_CHECKSUM_AUTH_FAILED");
        }
        replay_gate.inspect_incoming_frame(seq, wire)?;
        Ok(Self { command: cmd, sequence: seq, payload })
    }
}

/// Modelo de referencia exacto de la esponja ARX-256 (identico bit a bit al nucleo Verilog)
pub fn fpga_golden_arx256_transform(seed: &mut [u8; 32], context: &[u8; 32]) -> [u8; 32] {
    let mut state = [0u64; 4];
    for i in 0..4 {
        let s = u64::from_le_bytes(seed[i * 8..(i + 1) * 8].try_into().unwrap());
        let c = u64::from_le_bytes(context[i * 8..(i + 1) * 8].try_into().unwrap());
        state[i] = s ^ c;
    }
    for round in 0..12u64 {
        state[0] = state[0].wrapping_add(state[1]).wrapping_add(round ^ 0x9E37_79B9_7F4A_7C15);
        state[3] = (state[3] ^ state[0]).rotate_left(16);
        state[2] = state[2].wrapping_add(state[3]);
        state[1] = (state[1] ^ state[2]).rotate_left(12);
        state[0] = state[0].wrapping_add(state[1]);
        state[3] = (state[3] ^ state[0]).rotate_left(8);
        state[2] = state[2].wrapping_add(state[3]);
        state[1] = (state[1] ^ state[2]).rotate_left(7);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    state.zeroize();
    out
}
