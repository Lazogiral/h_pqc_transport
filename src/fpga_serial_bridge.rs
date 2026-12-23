//! Puente Serie Fisico Real USB-UART (115,200 bps, 8N1) Host <-> FPGA
//! Aprovisiona por sesion una clave MAC aleatoria de 128 bits (`0x00`), autentica
//! cada trama con MAC ARX-64 hardware y ejecuta limpieza `Zeroizing` al cerrar.

use crate::fpga_uart_protocol::{
    session_mac_key_to_auth32, FpgaCommand, FpgaUartFrame, MAX_UART_PAYLOAD_BYTES,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::io::{Read, Write};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct FpgaBridgeReport {
    pub port_path: String,
    pub baud_rate: u32,
    pub telemetry_hex: String,
    pub arx_input_hex: String,
    pub arx_fpga_hex: String,
    pub session_provisioned: bool,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn read_exact_uart_frame<R: Read>(port: &mut R) -> Result<Vec<u8>, String> {
    let mut b = [0u8; 1];
    loop {
        port.read_exact(&mut b)
            .map_err(|e| format!("ERR_UART_READ_SYNC_START: {}", e))?;
        if b[0] != 0xA5 {
            continue;
        }
        port.read_exact(&mut b)
            .map_err(|e| format!("ERR_UART_READ_SYNC_SECOND: {}", e))?;
        if b[0] == 0x5A {
            break;
        }
    }

    let mut hdr = [0u8; 10];
    port.read_exact(&mut hdr)
        .map_err(|e| format!("ERR_UART_READ_HEADER: {}", e))?;
    let payload_len = hdr[0] as usize;
    if payload_len > MAX_UART_PAYLOAD_BYTES {
        return Err("ERR_UART_RESPONSE_LEN_EXCEEDS_64".to_string());
    }

    let mut rest = vec![0u8; payload_len + 10];
    port.read_exact(&mut rest)
        .map_err(|e| format!("ERR_UART_READ_BODY_AND_MAC: {}", e))?;

    let mut full = Vec::with_capacity(12 + rest.len());
    full.extend_from_slice(&[0xA5, 0x5A]);
    full.extend_from_slice(&hdr);
    full.extend_from_slice(&rest);
    Ok(full)
}

/// Ejecuta una sesion completa autenticada por hardware contra la FPGA conectada por USB-UART.
pub fn run_fpga_bridge_session(
    port_path: &str,
    baud_rate: u32,
    factory_auth_key: &[u8; 32],
    arx_input_32: &[u8; 32],
) -> Result<FpgaBridgeReport, String> {
    let mut port = serialport::new(port_path, baud_rate)
        .timeout(Duration::from_millis(1500))
        .open()
        .map_err(|e| format!("ERR_UART_OPEN_PORT({}): {}", port_path, e))?;

    let mut session_mac_key_16 = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(&mut *session_mac_key_16);
    let session_auth_32 = session_mac_key_to_auth32(&session_mac_key_16);

    let mut seq: u64 = 1;
    let prov_frame = FpgaUartFrame {
        command: FpgaCommand::ProvisionSessionMacKey,
        sequence: seq,
        payload: session_mac_key_16.to_vec(),
    };
    let prov_wire = prov_frame
        .encode_wire(factory_auth_key)
        .map_err(|e| e.to_string())?;
    port.write_all(&prov_wire)
        .and_then(|_| port.flush())
        .map_err(|e| format!("ERR_UART_WRITE_PROVISION: {}", e))?;

    let prov_resp = read_exact_uart_frame(&mut port)?;
    let mut gate = crate::perimeter_lockdown::PerimeterAntiReplayGate::new(64);
    let _ = FpgaUartFrame::decode_and_verify_wire(&prov_resp, 0, &session_auth_32, &mut gate)
        .map_err(|e| e.to_string())?;

    seq += 1;
    let tele_frame = FpgaUartFrame {
        command: FpgaCommand::QuerySensorTelemetry,
        sequence: seq,
        payload: Vec::new(),
    };
    let tele_wire = tele_frame
        .encode_wire(&session_auth_32)
        .map_err(|e| e.to_string())?;
    port.write_all(&tele_wire)
        .and_then(|_| port.flush())
        .map_err(|e| format!("ERR_UART_WRITE_TELEMETRY: {}", e))?;
    let tele_resp = read_exact_uart_frame(&mut port)?;
    let tele_decoded =
        FpgaUartFrame::decode_and_verify_wire(&tele_resp, 0, &session_auth_32, &mut gate)
            .map_err(|e| e.to_string())?;

    seq += 1;
    let arx_frame = FpgaUartFrame {
        command: FpgaCommand::ExecuteArx256Core,
        sequence: seq,
        payload: arx_input_32.to_vec(),
    };
    let arx_wire = arx_frame
        .encode_wire(&session_auth_32)
        .map_err(|e| e.to_string())?;
    port.write_all(&arx_wire)
        .and_then(|_| port.flush())
        .map_err(|e| format!("ERR_UART_WRITE_ARX256: {}", e))?;
    let arx_resp = read_exact_uart_frame(&mut port)?;
    let arx_decoded =
        FpgaUartFrame::decode_and_verify_wire(&arx_resp, 0, &session_auth_32, &mut gate)
            .map_err(|e| e.to_string())?;

    Ok(FpgaBridgeReport {
        port_path: port_path.to_string(),
        baud_rate,
        telemetry_hex: hex_encode(&tele_decoded.payload),
        arx_input_hex: hex_encode(arx_input_32),
        arx_fpga_hex: hex_encode(&arx_decoded.payload),
        session_provisioned: true,
    })
}
