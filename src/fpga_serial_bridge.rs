//! Puente Serie Fisico Real USB-UART (115,200 bps, 8N1) Host <-> FPGA
//! Preserva firmas y tipos publicos (`digest_prefix: [u8; 4]` y `trigger_fpga_emergency_purge`)
//! usando `ring::rand::SystemRandom`, `std::fs::OpenOptions` y `session_mac_key_to_auth32`.

use crate::fpga_uart_protocol::{
    fpga_golden_arx256_transform, session_mac_key_to_auth32, FpgaCommand, FpgaUartFrame,
    MAX_UART_PAYLOAD_BYTES,
};
use crate::perimeter_lockdown::PerimeterAntiReplayGate;
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct FpgaBridgeReport {
    pub target_port: String,
    pub seed_loaded: bool,
    pub arx_verified_match: bool,
    pub digest_prefix: [u8; 4],
}

fn read_exact_uart_frame<R: Read>(port: &mut R) -> Result<Vec<u8>, &'static str> {
    let mut b = [0u8; 1];
    loop {
        port.read_exact(&mut b)
            .map_err(|_| "ERR_UART_READ_SYNC_START")?;
        if b[0] != 0xA5 {
            continue;
        }
        port.read_exact(&mut b)
            .map_err(|_| "ERR_UART_READ_SYNC_SECOND")?;
        if b[0] == 0x5A {
            break;
        }
    }

    let mut hdr = [0u8; 10];
    port.read_exact(&mut hdr)
        .map_err(|_| "ERR_UART_READ_HEADER")?;
    let payload_len = hdr[0] as usize;
    if payload_len > MAX_UART_PAYLOAD_BYTES {
        return Err("ERR_UART_RESPONSE_LEN_EXCEEDS_64");
    }

    let mut rest = vec![0u8; payload_len + 10];
    port.read_exact(&mut rest)
        .map_err(|_| "ERR_UART_READ_BODY_AND_MAC")?;

    let mut full = Vec::with_capacity(12 + rest.len());
    full.extend_from_slice(&[0xA5, 0x5A]);
    full.extend_from_slice(&hdr);
    full.extend_from_slice(&rest);
    Ok(full)
}

/// Ejecuta una sesion completa autenticada por hardware contra la FPGA por dispositivo serie.
pub fn run_fpga_bridge_session(
    port_path: &str,
    auth_key: &[u8; 32],
    ephemeral_seed: &[u8; 32],
    peer_nonce: &[u8; 32],
) -> Result<FpgaBridgeReport, &'static str> {
    let mut port = OpenOptions::new()
        .read(true)
        .write(true)
        .open(port_path)
        .map_err(|_| "ERR_UART_OPEN_PORT")?;

    let mut session_mac_key_16 = Zeroizing::new([0u8; 16]);
    SystemRandom::new()
        .fill(&mut *session_mac_key_16)
        .map_err(|_| "ERR_CSPRNG_SESSION_MAC_KEY")?;
    let session_auth_32 = session_mac_key_to_auth32(&session_mac_key_16);

    let mut gate = PerimeterAntiReplayGate::new(64);
    let mut seq: u64 = 1;

    let prov_wire = FpgaUartFrame {
        command: FpgaCommand::ProvisionSessionMacKey,
        sequence: seq,
        payload: session_mac_key_16.to_vec(),
    }
    .encode_wire(auth_key)?;
    port.write_all(&prov_wire)
        .and_then(|_| port.flush())
        .map_err(|_| "ERR_UART_WRITE_PROVISION")?;
    let prov_resp = read_exact_uart_frame(&mut port)?;
    let _ = FpgaUartFrame::decode_and_verify_wire(&prov_resp, 0, &session_auth_32, &mut gate)?;

    seq += 1;
    let seed_wire = FpgaUartFrame {
        command: FpgaCommand::LoadEphemeralSeed,
        sequence: seq,
        payload: ephemeral_seed.to_vec(),
    }
    .encode_wire(&session_auth_32)?;
    port.write_all(&seed_wire)
        .and_then(|_| port.flush())
        .map_err(|_| "ERR_UART_WRITE_SEED")?;
    let seed_resp = read_exact_uart_frame(&mut port)?;
    let _ = FpgaUartFrame::decode_and_verify_wire(&seed_resp, 0, &session_auth_32, &mut gate)?;

    seq += 1;
    let arx_wire = FpgaUartFrame {
        command: FpgaCommand::ExecuteArx256Core,
        sequence: seq,
        payload: peer_nonce.to_vec(),
    }
    .encode_wire(&session_auth_32)?;
    port.write_all(&arx_wire)
        .and_then(|_| port.flush())
        .map_err(|_| "ERR_UART_WRITE_ARX256")?;
    let arx_resp = read_exact_uart_frame(&mut port)?;
    let arx_decoded =
        FpgaUartFrame::decode_and_verify_wire(&arx_resp, 0, &session_auth_32, &mut gate)?;

    let mut seed_copy = Zeroizing::new(*ephemeral_seed);
    let expected = fpga_golden_arx256_transform(&mut seed_copy, peer_nonce);
    let matched = arx_decoded.payload.len() == 32
        && arx_decoded.payload.ct_eq(&expected).unwrap_u8() == 1;

    let mut digest_prefix = [0u8; 4];
    if arx_decoded.payload.len() >= 4 {
        digest_prefix.copy_from_slice(&arx_decoded.payload[0..4]);
    }

    Ok(FpgaBridgeReport {
        target_port: port_path.to_string(),
        seed_loaded: true,
        arx_verified_match: matched,
        digest_prefix,
    })
}

/// Envia una trama autenticada de purga de emergencia (`0xFF`) hacia la FPGA
/// preservando la firma publica de 2 argumentos usada por `src/bin/nexus_live.rs`.
pub fn trigger_fpga_emergency_purge(
    port_path: &str,
    auth_key: &[u8; 32],
) -> Result<bool, &'static str> {
    let mut port = OpenOptions::new()
        .read(true)
        .write(true)
        .open(port_path)
        .map_err(|_| "ERR_UART_OPEN_PORT")?;

    let purge_wire = FpgaUartFrame {
        command: FpgaCommand::EmergencyZeroizePurge,
        sequence: u64::MAX,
        payload: Vec::new(),
    }
    .encode_wire(auth_key)?;

    port.write_all(&purge_wire)
        .and_then(|_| port.flush())
        .map_err(|_| "ERR_UART_WRITE_EMERGENCY_PURGE")?;
    Ok(true)
}

/// Enlace autenticado bidireccional Host <-> FPGA con proteccion anti-replay y anti-rollback.
#[derive(Debug, Clone)]
pub struct AuthenticatedFpgaBusLink {
    auth_key: Zeroizing<[u8; 32]>,
    tx_seq: u64,
    replay_gate: PerimeterAntiReplayGate,
}

impl AuthenticatedFpgaBusLink {
    pub fn new(session_key_16: &[u8; 16]) -> Self {
        Self {
            auth_key: session_mac_key_to_auth32(session_key_16),
            tx_seq: 0,
            replay_gate: PerimeterAntiReplayGate::new(64),
        }
    }

    pub fn from_auth_key_32(auth_key: &[u8; 32]) -> Self {
        Self {
            auth_key: Zeroizing::new(*auth_key),
            tx_seq: 0,
            replay_gate: PerimeterAntiReplayGate::new(64),
        }
    }

    pub fn seal_host_to_fpga_frame(
        &mut self,
        command: FpgaCommand,
        payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or("ERR_FPGA_BUS_SEQ_OVERFLOW")?;
        FpgaUartFrame {
            command,
            sequence: self.tx_seq,
            payload: payload.to_vec(),
        }
        .encode_wire(&self.auth_key)
    }

    pub fn open_fpga_to_host_frame(
        &mut self,
        wire: &[u8],
    ) -> Result<FpgaUartFrame, &'static str> {
        FpgaUartFrame::decode_and_verify_wire(wire, 0, &self.auth_key, &mut self.replay_gate)
            .map_err(|e| {
                if e.contains("REPLAY") || e.contains("ROLLBACK") || e.contains("SEQ") {
                    "ERR_FPGA_BUS_REPLAY_OR_ROLLBACK"
                } else {
                    e
                }
            })
    }
}

