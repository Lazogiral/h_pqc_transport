//! Puente Serie Real Host <-> FPGA (UART 115200 baudios, V107.0.0)
//! - Usa secuencias CSPRNG de 64 bits + incrementos monótonos (sin dependencia de reloj NTP).
//! - Soporta purga de emergencia hardware (`0xFF`) ante alarma de intrusión o hombre muerto.

use crate::fpga_uart_protocol::{
    fpga_golden_arx256_transform, FpgaCommand, FpgaUartFrame,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct FpgaBridgeStatus {
    pub target_port: String,
    pub seed_loaded: bool,
    pub arx_verified_match: bool,
    pub digest_prefix: [u8; 4],
}

pub struct RealFpgaSerialPort {
    file: File,
    pub port_path: String,
}

impl RealFpgaSerialPort {
    pub fn open_115200(port_path: &str) -> Result<Self, &'static str> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(port_path)
            .map_err(|_| "ERR_FPGA_SERIAL_PORT_OPEN_FAILED")?;

        let fd = file.as_raw_fd();
        unsafe {
            let mut tio: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut tio) != 0 {
                return Err("ERR_FPGA_TCGETATTR_FAILED");
            }
            libc::cfmakeraw(&mut tio);
            libc::cfsetispeed(&mut tio, libc::B115200);
            libc::cfsetospeed(&mut tio, libc::B115200);
            tio.c_cflag |= libc::CLOCAL | libc::CREAD | libc::CS8;
            tio.c_cflag &= !(libc::PARENB | libc::CSTOPB | libc::CRTSCTS);
            tio.c_cc[libc::VMIN] = 0;
            tio.c_cc[libc::VTIME] = 20;

            if libc::tcsetattr(fd, libc::TCSANOW, &tio) != 0 {
                return Err("ERR_FPGA_TCSETATTR_FAILED");
            }
            libc::tcflush(fd, libc::TCIOFLUSH);
        }

        Ok(Self {
            file,
            port_path: port_path.to_string(),
        })
    }

    pub fn send_frame(&mut self, frame: &FpgaUartFrame, auth_key: &[u8; 32]) -> Result<(), &'static str> {
        let wire = frame.encode_wire(auth_key)?;
        self.file
            .write_all(&wire)
            .map_err(|_| "ERR_FPGA_UART_WRITE_FAILED")?;
        self.file.flush().map_err(|_| "ERR_FPGA_UART_FLUSH_FAILED")?;
        Ok(())
    }

    pub fn read_exact_bytes(&mut self, len: usize) -> Result<Vec<u8>, &'static str> {
        let mut buf = vec![0u8; len];
        let mut read_total = 0;
        while read_total < len {
            let n = self
                .file
                .read(buf.get_mut(read_total..).unwrap())
                .map_err(|_| "ERR_FPGA_UART_READ_FAILED")?;
            if n == 0 {
                return Err("ERR_FPGA_UART_RESPONSE_TIMEOUT_CHECK_WIRING");
            }
            read_total += n;
        }
        Ok(buf)
    }
}

fn generate_csprng_base_seq(min_val: u64) -> Result<u64, &'static str> {
    let mut seq_bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut seq_bytes)
        .map_err(|_| "ERR_FPGA_CSPRNG_SEQ_GEN")?;
    Ok((u64::from_be_bytes(seq_bytes) & 0x7FFF_FFFF_FFFF_FFF0).max(min_val))
}

/// Ejecuta sesión completa autenticada con FPGA física usando secuencias CSPRNG monotónicas:
/// 0. Provisiona `session_mac_key` de 16B (`0x00`) autenticada con `auth_key`
/// 1. Carga semilla efímera (`0x01`) autenticada con `session_mac_key`
/// 2. Ejecuta núcleo ARX-256 (`0x02`) y verifica digest contra modelo dorado
pub fn run_fpga_bridge_session(
    port_path: &str,
    auth_key: &[u8; 32],
    seed_32: &[u8; 32],
    context_32: &[u8; 32],
) -> Result<FpgaBridgeStatus, &'static str> {
    let mut port = RealFpgaSerialPort::open_115200(port_path)?;
    let base_seq = generate_csprng_base_seq(1)?;

    let mut session_mac_key_16 = Zeroizing::new([0u8; 16]);
    SystemRandom::new()
        .fill(&mut *session_mac_key_16)
        .map_err(|_| "ERR_FPGA_SESSION_KEY_RNG")?;

    let mut session_auth_32 = Zeroizing::new([0u8; 32]);
    session_auth_32
        .get_mut(0..8)
        .unwrap()
        .copy_from_slice(session_mac_key_16.get(8..16).unwrap());
    session_auth_32
        .get_mut(8..16)
        .unwrap()
        .copy_from_slice(session_mac_key_16.get(0..8).unwrap());

    let provision_frame = FpgaUartFrame {
        command: FpgaCommand::ProvisionSessionMacKey,
        sequence: base_seq,
        payload: session_mac_key_16.to_vec(),
    };
    port.send_frame(&provision_frame, auth_key)?;
    std::thread::sleep(std::time::Duration::from_millis(10));

    let load_frame = FpgaUartFrame {
        command: FpgaCommand::LoadEphemeralSeed,
        sequence: base_seq + 1,
        payload: seed_32.to_vec(),
    };
    port.send_frame(&load_frame, &session_auth_32)?;
    std::thread::sleep(std::time::Duration::from_millis(10));

    let exec_frame = FpgaUartFrame {
        command: FpgaCommand::ExecuteArx256Core,
        sequence: base_seq + 2,
        payload: context_32.to_vec(),
    };
    port.send_frame(&exec_frame, &session_auth_32)?;

    let rx_digest_vec = port.read_exact_bytes(32)?;
    let mut fpga_digest = [0u8; 32];
    fpga_digest.copy_from_slice(&rx_digest_vec);

    let mut golden_seed = *seed_32;
    let expected_digest = fpga_golden_arx256_transform(&mut golden_seed, context_32);
    if fpga_digest != expected_digest {
        return Err("ERR_FPGA_SILICON_DIGEST_MISMATCH_WITH_GOLDEN_MODEL");
    }

    let mut digest_prefix = [0u8; 4];
    digest_prefix.copy_from_slice(fpga_digest.get(..4).unwrap());

    Ok(FpgaBridgeStatus {
        target_port: port_path.to_string(),
        seed_loaded: true,
        arx_verified_match: true,
        digest_prefix,
    })
}

/// Envía orden de purga destructiva instantánea `0xFF` autenticada
pub fn trigger_fpga_emergency_purge(port_path: &str, auth_key: &[u8; 32]) -> Result<(), &'static str> {
    let mut port = RealFpgaSerialPort::open_115200(port_path)?;
    let purge_seq = generate_csprng_base_seq(10)?;
    let purge_frame = FpgaUartFrame {
        command: FpgaCommand::EmergencyZeroizePurge,
        sequence: purge_seq,
        payload: Vec::new(),
    };
    port.send_frame(&purge_frame, auth_key)
}
