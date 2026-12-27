//! Puente Serie Real Host <-> FPGA (UART 115200 baudios, Linux + Windows + Simulador, V111.0.0)

use crate::fpga_uart_protocol::{
    compute_fpga_hardware_arx64_mac, fpga_golden_arx256_transform, session_mac_key_to_auth32,
    FpgaCommand, FpgaUartFrame,
};
use core::sync::atomic::{AtomicU64, Ordering};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub type ByteVec = Vec<u8>;

static MONOTONIC_FPGA_SEQ_FLOOR: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct FpgaBridgeStatus {
    pub target_port: String,
    pub seed_loaded: bool,
    pub arx_verified_match: bool,
    pub digest_prefix: [u8; 4],
}

enum SerialBackend {
    Simulated {
        last_seed: [u8; 32],
        last_context: [u8; 32],
        rx_queue: ByteVec,
    },
    #[cfg(unix)]
    UnixFile(File),
    #[cfg(target_os = "windows")]
    WindowsFile(File),
}

pub struct RealFpgaSerialPort {
    backend: SerialBackend,
    pub port_path: String,
}

impl RealFpgaSerialPort {
    pub fn open_115200(port_path: &str) -> Result<Self, &'static str> {
        if port_path.contains("sim") || port_path.contains("mock") {
            return Ok(Self {
                backend: SerialBackend::Simulated {
                    last_seed: [0u8; 32],
                    last_context: [0u8; 32],
                    rx_queue: Vec::new(),
                },
                port_path: port_path.to_string(),
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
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

            return Ok(Self {
                backend: SerialBackend::UnixFile(file),
                port_path: port_path.to_string(),
            });
        }

        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("mode")
                .args([port_path, "BAUD=115200", "PARITY=n", "DATA=8", "STOP=1"])
                .status();
            let win_path = if port_path.starts_with(r"\\.\") {
                port_path.to_string()
            } else {
                format!(r"\\.\{}", port_path)
            };
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&win_path)
                .map_err(|_| "ERR_FPGA_WINDOWS_COM_OPEN_FAILED")?;
            return Ok(Self {
                backend: SerialBackend::WindowsFile(file),
                port_path: port_path.to_string(),
            });
        }

        #[allow(unreachable_code)]
        Err("ERR_UNSUPPORTED_SERIAL_PLATFORM")
    }

    pub fn send_frame(&mut self, frame: &FpgaUartFrame, auth_key: &[u8; 32]) -> Result<(), &'static str> {
        let wire = frame.encode_wire(auth_key)?;
        match &mut self.backend {
            SerialBackend::Simulated {
                last_seed,
                last_context,
                rx_queue,
            } => {
                match frame.command {
                    FpgaCommand::LoadEphemeralSeed => {
                        if frame.payload.len() == 32 {
                            last_seed.copy_from_slice(&frame.payload);
                        }
                    }
                    FpgaCommand::ExecuteArx256Core => {
                        if frame.payload.len() == 32 {
                            last_context.copy_from_slice(&frame.payload);
                            let mut s = *last_seed;
                            let digest = fpga_golden_arx256_transform(&mut s, last_context);
                            rx_queue.extend_from_slice(&digest);
                        }
                    }
                    FpgaCommand::EmergencyZeroizePurge => {
                        *last_seed = [0u8; 32];
                        *last_context = [0u8; 32];
                        rx_queue.clear();
                    }
                    _ => {}
                }
                Ok(())
            }
            #[cfg(unix)]
            SerialBackend::UnixFile(file) => {
                file.write_all(&wire)
                    .map_err(|_| "ERR_FPGA_UART_WRITE_FAILED")?;
                file.flush().map_err(|_| "ERR_FPGA_UART_FLUSH_FAILED")?;
                Ok(())
            }
            #[cfg(target_os = "windows")]
            SerialBackend::WindowsFile(file) => {
                file.write_all(&wire)
                    .map_err(|_| "ERR_FPGA_UART_WRITE_FAILED")?;
                file.flush().map_err(|_| "ERR_FPGA_UART_FLUSH_FAILED")?;
                Ok(())
            }
        }
    }
    pub fn read_exact_bytes(&mut self, len: usize) -> Result<ByteVec, &'static str> {
        match &mut self.backend {
            SerialBackend::Simulated { rx_queue, .. } => {
                if rx_queue.len() < len {
                    return Err("ERR_FPGA_SIM_NO_DATA_READY");
                }
                Ok(rx_queue.drain(..len).collect())
            }
            #[cfg(unix)]
            SerialBackend::UnixFile(file) => {
                let mut buf = vec![0u8; len];
                let mut read_total = 0;
                while read_total < len {
                    let n = file
                        .read(buf.get_mut(read_total..).unwrap())
                        .map_err(|_| "ERR_FPGA_UART_READ_FAILED")?;
                    if n == 0 {
                        return Err("ERR_FPGA_UART_RESPONSE_TIMEOUT_CHECK_WIRING");
                    }
                    read_total += n;
                }
                Ok(buf)
            }
            #[cfg(target_os = "windows")]
            SerialBackend::WindowsFile(file) => {
                let mut buf = vec![0u8; len];
                let mut read_total = 0;
                while read_total < len {
                    let n = file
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
    }
}

fn generate_monotonic_base_seq(min_val: u64) -> Result<u64, &'static str> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let mut jitter = [0u8; 2];
    SystemRandom::new()
        .fill(&mut jitter)
        .map_err(|_| "ERR_FPGA_CSPRNG_SEQ_GEN")?;
    let candidate = ((nanos & 0x0FFF_FFFF_FFFF_FF00) | (u16::from_be_bytes(jitter) as u64)).max(min_val);

    let mut prev = MONOTONIC_FPGA_SEQ_FLOOR.load(Ordering::SeqCst);
    loop {
        if prev > u64::MAX - 1024 {
            return Err("ERR_FPGA_SEQ_SPACE_EXHAUSTED_RESET_REQUIRED");
        }
        let next = candidate.max(prev + 16);
        if next > u64::MAX - 1024 {
            return Err("ERR_FPGA_SEQ_SPACE_EXHAUSTED_RESET_REQUIRED");
        }
        match MONOTONIC_FPGA_SEQ_FLOOR.compare_exchange_weak(
            prev,
            next,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return Ok(next),
            Err(actual) => prev = actual,
        }
    }
}

pub fn run_fpga_bridge_session(
    port_path: &str,
    auth_key: &[u8; 32],
    seed_32: &[u8; 32],
    context_32: &[u8; 32],
) -> Result<FpgaBridgeStatus, &'static str> {
    let mut port = RealFpgaSerialPort::open_115200(port_path)?;
    let base_seq = generate_monotonic_base_seq(1)?;

    let mut session_mac_key_16 = Zeroizing::new([0u8; 16]);
    SystemRandom::new()
        .fill(&mut *session_mac_key_16)
        .map_err(|_| "ERR_FPGA_SESSION_KEY_RNG")?;

    let session_auth_32 = session_mac_key_to_auth32(&session_mac_key_16);

    let provision_frame = FpgaUartFrame {
        command: FpgaCommand::ProvisionSessionMacKey,
        sequence: base_seq,
        payload: session_mac_key_16.to_vec(),
    };
    port.send_frame(&provision_frame, auth_key)?;

    let load_frame = FpgaUartFrame {
        command: FpgaCommand::LoadEphemeralSeed,
        sequence: base_seq + 1,
        payload: seed_32.to_vec(),
    };
    port.send_frame(&load_frame, &session_auth_32)?;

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

pub fn trigger_fpga_emergency_purge(port_path: &str, auth_key: &[u8; 32]) -> Result<(), &'static str> {
    let mut port = RealFpgaSerialPort::open_115200(port_path)?;
    let purge_seq = generate_monotonic_base_seq(10)?;
    let purge_frame = FpgaUartFrame {
        command: FpgaCommand::EmergencyZeroizePurge,
        sequence: purge_seq,
        payload: Vec::new(),
    };
    port.send_frame(&purge_frame, auth_key)
}

pub struct AuthenticatedFpgaBusLink {
    session_key: Zeroizing<[u8; 32]>,
    tx_seq: u64,
    rx_highest_seq: u64,
}

impl AuthenticatedFpgaBusLink {
    pub fn new(session_key: [u8; 32]) -> Self {
        Self::establish_with_session_key(session_key)
    }

    pub fn establish_with_session_key(session_key: [u8; 32]) -> Self {
        Self {
            session_key: Zeroizing::new(session_key),
            tx_seq: 1,
            rx_highest_seq: 0,
        }
    }

    pub fn seal_host_to_fpga_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
    ) -> Result<ByteVec, &'static str> {
        let cmd = FpgaCommand::from_u8(opcode)?;
        let frame = FpgaUartFrame {
            command: cmd,
            sequence: self.tx_seq,
            payload: payload.to_vec(),
        };
        let wire = frame.encode_wire(&self.session_key)?;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or("ERR_FPGA_BUS_TX_SEQ_OVERFLOW")?;
        Ok(wire)
    }

    pub fn open_fpga_to_host_frame(
        &mut self,
        wire: &[u8],
    ) -> Result<(u8, ByteVec), &'static str> {
        let mut gate = crate::perimeter_lockdown::PerimeterAntiReplayGate::new(128);
        let frame = FpgaUartFrame::decode_and_verify_wire(
            wire,
            0,
            &self.session_key,
            &mut gate,
        )
        .map_err(|e| match e {
            "ERR_FPGA_UART_CHECKSUM_AUTH_FAILED" => "ERR_FPGA_BUS_MAC_AUTH_FAILED",
            other => other,
        })?;

        if frame.sequence <= self.rx_highest_seq {
            return Err("ERR_FPGA_BUS_REPLAY_OR_ROLLBACK");
        }
        self.rx_highest_seq = frame.sequence;
        Ok((frame.command as u8, frame.payload))
    }

    pub fn verify_fpga_reply_frame(
        &mut self,
        reply_seq: u64,
        reply_payload: &[u8],
        reply_mac_8: &[u8; 8],
    ) -> Result<(), &'static str> {
        if reply_seq <= self.rx_highest_seq {
            return Err("ERR_FPGA_REPLY_REPLAY_OR_ROLLBACK");
        }
        let mut msg = Vec::with_capacity(9 + reply_payload.len());
        msg.push(reply_payload.len() as u8);
        msg.extend_from_slice(&reply_seq.to_be_bytes());
        msg.extend_from_slice(reply_payload);

        let expected = compute_fpga_hardware_arx64_mac(&self.session_key, &msg);
        if expected.ct_eq(reply_mac_8).unwrap_u8() != 1 {
            return Err("ERR_FPGA_REPLY_MAC_MISMATCH");
        }
        self.rx_highest_seq = reply_seq;
        Ok(())
    }
}
