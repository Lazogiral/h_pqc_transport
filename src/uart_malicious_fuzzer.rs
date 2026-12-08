//! Generador de Trafico Malicioso por Puerto Serie (HPQC-NEXUS V61.0.0)
//! Lanza 4 vectores de ataque contra el analizador de tramas UART/FPGA:
//! 1. Estallido de buffer (> 64 bytes)
//! 2. Trama truncada por timeout fisico (> 50,000 ciclos)
//! 3. Repeticion de paquete autenticado capturado
//! 4. Adulteracion de 1 bit en el codigo de operacion

use crate::fpga_uart_protocol::{
    FpgaCommand, FpgaUartFrame, MAX_INTER_BYTE_TIMEOUT_TICKS,
};
use crate::perimeter_lockdown::PerimeterAntiReplayGate;

pub struct MaliciousUartReport {
    pub attacks_launched: usize,
    pub attacks_neutralized: usize,
}

pub fn run_malicious_uart_traffic_campaign(auth_key: &[u8; 32]) -> Result<MaliciousUartReport, &'static str> {
    let mut gate = PerimeterAntiReplayGate::new(256);
    let mut neutralized = 0usize;

    // Trama legitima de referencia (seq = 10)
    let legit = FpgaUartFrame {
        command: FpgaCommand::ExecuteArx256Core,
        sequence: 10,
        payload: vec![0x42u8; 32],
    };
    let wire_legit = legit.encode_wire(auth_key)?;
    assert!(FpgaUartFrame::decode_and_verify_wire(&wire_legit, 100, auth_key, &mut gate).is_ok());

    // Ataque 1: Paquete gigante de 180 bytes (estallido de buffer)
    let mut giant_wire = vec![0xA5, 0x5A, 180, 0x02];
    giant_wire.extend_from_slice(&[0xEEu8; 198]);
    if FpgaUartFrame::decode_and_verify_wire(&giant_wire, 100, auth_key, &mut gate).is_err() {
        neutralized += 1;
    }

    // Ataque 2: Trama truncada / demorada mas alla del timeout fisico de la maquina de estados
    if FpgaUartFrame::decode_and_verify_wire(
        &wire_legit,
        MAX_INTER_BYTE_TIMEOUT_TICKS + 500,
        auth_key,
        &mut gate,
    )
    .is_err()
    {
        neutralized += 1;
    }

    // Ataque 3: Repeticion de trama valida capturada
    if FpgaUartFrame::decode_and_verify_wire(&wire_legit, 100, auth_key, &mut gate).is_err() {
        neutralized += 1;
    }

    // Ataque 4: Adulteracion de 1 bit en el comando de la trama legitima (seq = 11)
    let legit_next = FpgaUartFrame {
        command: FpgaCommand::ExecuteArx256Core,
        sequence: 11,
        payload: vec![0x42u8; 32],
    };
    let mut tampered = legit_next.encode_wire(auth_key)?;
    tampered[3] ^= 0x01;
    if FpgaUartFrame::decode_and_verify_wire(&tampered, 100, auth_key, &mut gate).is_err() {
        neutralized += 1;
    }

    if neutralized != 4 {
        return Err("ERR_MALICIOUS_UART_ATTACK_BYPASSED_PARSER");
    }
    Ok(MaliciousUartReport {
        attacks_launched: 4,
        attacks_neutralized: neutralized,
    })
}
