//! Transceptor de Radio Cruda Capa 2 sin TCP/IP (HPQC-NEXUS V125.0.0)
//! Integra Nexus-L2-UltraFrame + Salto de Frecuencia FHSS + FEC Silencioso 2-de-4
//! sobre modems RF serie (LoRa/FSK UART) o tuberias SDR (GNU Radio), sin pila IP.

use crate::pqc_fhss_coordinator::PqcFhssFrequencyHopper;
use crate::silent_fec_reed_solomon::SilentFecEncodedGroup;
use hpqc_core::ultra_frame_l2::{
    UltraFrameError, UltraFrameL2Transceiver, ULTRA_MAX_WIRE_LEN, ULTRA_MIN_WIRE_LEN,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const SLIP_END: u8 = 0xC0;
const SLIP_ESC: u8 = 0xDB;
const SLIP_ESC_END: u8 = 0xDC;
const SLIP_ESC_ESC: u8 = 0xDD;

enum RfPhysicalBackend {
    SimulatedLoopback {
        tx_air_queue: VecDeque<Vec<u8>>,
        rx_air_queue: VecDeque<Vec<u8>>,
    },
    #[cfg(unix)]
    UnixSerialModem(File),
    #[cfg(target_os = "windows")]
    WindowsSerialModem(File),
}

pub struct RawRfLayer2Transceiver {
    l2_core: UltraFrameL2Transceiver,
    fhss_hopper: PqcFhssFrequencyHopper,
    backend: RfPhysicalBackend,
    calibrated_base_slot: u64,
    calibrated_at: Instant,
    pub port_name: String,
    pub epoch_step_secs: u64,
    pub frames_transmitted: u64,
    pub frames_received: u64,
}

impl RawRfLayer2Transceiver {
    pub fn open_rf_link(
        port_path: &str,
        transec_key: [u8; 32],
        tx_root_key: [u8; 32],
        rx_root_key: [u8; 32],
        base_freq_khz: u64,
        num_channels: u64,
    ) -> Result<Self, &'static str> {
        let l2_core = UltraFrameL2Transceiver::new(transec_key, tx_root_key, rx_root_key);
        let fhss_hopper = PqcFhssFrequencyHopper::new(transec_key, base_freq_khz, num_channels);
        let epoch_step_secs = 30u64;
        let calibrated_base_slot = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / epoch_step_secs;
        let calibrated_at = Instant::now();

        if port_path.contains("sim") || port_path.contains("mock") {
            return Ok(Self {
                l2_core,
                fhss_hopper,
                backend: RfPhysicalBackend::SimulatedLoopback {
                    tx_air_queue: VecDeque::new(),
                    rx_air_queue: VecDeque::new(),
                },
                calibrated_base_slot,
                calibrated_at,
                port_name: port_path.to_string(),
                epoch_step_secs,
                frames_transmitted: 0,
                frames_received: 0,
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(port_path)
                .map_err(|_| "ERR_RF_MODEM_PORT_OPEN_FAILED")?;

            let fd = file.as_raw_fd();
            unsafe {
                let mut tio: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(fd, &mut tio) != 0 {
                    return Err("ERR_RF_MODEM_TCGETATTR_FAILED");
                }
                libc::cfmakeraw(&mut tio);
                libc::cfsetispeed(&mut tio, libc::B115200);
                libc::cfsetospeed(&mut tio, libc::B115200);
                tio.c_cflag |= libc::CLOCAL | libc::CREAD | libc::CS8;
                tio.c_cflag &= !(libc::PARENB | libc::CSTOPB | libc::CRTSCTS);
                tio.c_cc[libc::VMIN] = 0;
                tio.c_cc[libc::VTIME] = 10;
                if libc::tcsetattr(fd, libc::TCSANOW, &tio) != 0 {
                    return Err("ERR_RF_MODEM_TCSETATTR_FAILED");
                }
                libc::tcflush(fd, libc::TCIOFLUSH);
            }

            return Ok(Self {
                l2_core,
                fhss_hopper,
                backend: RfPhysicalBackend::UnixSerialModem(file),
                calibrated_base_slot,
                calibrated_at,
                port_name: port_path.to_string(),
                epoch_step_secs,
                frames_transmitted: 0,
                frames_received: 0,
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
                .map_err(|_| "ERR_RF_MODEM_WINDOWS_COM_OPEN_FAILED")?;
            return Ok(Self {
                l2_core,
                fhss_hopper,
                backend: RfPhysicalBackend::WindowsSerialModem(file),
                calibrated_base_slot,
                calibrated_at,
                port_name: port_path.to_string(),
                epoch_step_secs,
                frames_transmitted: 0,
                frames_received: 0,
            });
        }

        #[allow(unreachable_code)]
        Err("ERR_UNSUPPORTED_RF_PLATFORM")
    }

    pub fn current_epoch_slot(&self) -> u64 {
        let elapsed_slots = self.calibrated_at.elapsed().as_secs() / self.epoch_step_secs.max(1);
        self.calibrated_base_slot.saturating_add(elapsed_slots)
    }

    pub fn active_fhss_carrier_khz(&self, slot_override: Option<u64>) -> Result<u64, &'static str> {
        let slot = slot_override.unwrap_or_else(|| self.current_epoch_slot());
        self.fhss_hopper.channel_freq_khz_for_slot(slot)
    }

    fn slip_encode_frame(raw_l2: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(raw_l2.len() + 16);
        out.push(SLIP_END);
        for &b in raw_l2 {
            match b {
                SLIP_END => {
                    out.push(SLIP_ESC);
                    out.push(SLIP_ESC_END);
                }
                SLIP_ESC => {
                    out.push(SLIP_ESC);
                    out.push(SLIP_ESC_ESC);
                }
                other => out.push(other),
            }
        }
        out.push(SLIP_END);
        out
    }

    fn slip_decode_frame(encoded: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut decoded = Vec::with_capacity(encoded.len());
        let mut escaped = false;
        for &b in encoded {
            if b == SLIP_END {
                if !decoded.is_empty() {
                    break;
                }
                continue;
            }
            if escaped {
                match b {
                    SLIP_ESC_END => decoded.push(SLIP_END),
                    SLIP_ESC_ESC => decoded.push(SLIP_ESC),
                    _ => return Err("ERR_SLIP_INVALID_ESCAPE"),
                }
                escaped = false;
            } else if b == SLIP_ESC {
                escaped = true;
            } else {
                decoded.push(b);
            }
        }
        if decoded.is_empty() {
            return Err("ERR_SLIP_EMPTY_FRAME");
        }
        Ok(decoded)
    }

    fn write_physical_frame(&mut self, slip_bytes: &[u8]) -> Result<(), &'static str> {
        match &mut self.backend {
            RfPhysicalBackend::SimulatedLoopback { tx_air_queue, .. } => {
                tx_air_queue.push_back(slip_bytes.to_vec());
                Ok(())
            }
            #[cfg(unix)]
            RfPhysicalBackend::UnixSerialModem(file) => {
                file.write_all(slip_bytes)
                    .map_err(|_| "ERR_RF_UART_WRITE_FAILED")?;
                file.flush().map_err(|_| "ERR_RF_UART_FLUSH_FAILED")?;
                Ok(())
            }
            #[cfg(target_os = "windows")]
            RfPhysicalBackend::WindowsSerialModem(file) => {
                file.write_all(slip_bytes)
                    .map_err(|_| "ERR_RF_UART_WRITE_FAILED")?;
                file.flush().map_err(|_| "ERR_RF_UART_FLUSH_FAILED")?;
                Ok(())
            }
        }
    }

    fn read_physical_frame(&mut self) -> Result<Vec<u8>, &'static str> {
        match &mut self.backend {
            RfPhysicalBackend::SimulatedLoopback { rx_air_queue, .. } => {
                rx_air_queue.pop_front().ok_or("ERR_RF_SIM_AIR_QUEUE_EMPTY")
            }
            #[cfg(unix)]
            RfPhysicalBackend::UnixSerialModem(file) => {
                let mut acc = Vec::with_capacity(ULTRA_MAX_WIRE_LEN + 32);
                let mut byte_buf = [0u8; 1];
                let mut started = false;
                loop {
                    let n = file
                        .read(&mut byte_buf)
                        .map_err(|_| "ERR_RF_UART_READ_FAILED")?;
                    if n == 0 {
                        return Err("ERR_RF_UART_READ_TIMEOUT");
                    }
                    let b = byte_buf[0];
                    if b == SLIP_END {
                        if started && !acc.is_empty() {
                            acc.push(SLIP_END);
                            return Ok(acc);
                        }
                        started = true;
                        acc.clear();
                        acc.push(SLIP_END);
                    } else if started {
                        if acc.len() > (ULTRA_MAX_WIRE_LEN * 2) + 16 {
                            return Err("ERR_RF_SLIP_OVERSIZED_FRAME");
                        }
                        acc.push(b);
                    }
                }
            }
            #[cfg(target_os = "windows")]
            RfPhysicalBackend::WindowsSerialModem(file) => {
                let mut acc = Vec::with_capacity(ULTRA_MAX_WIRE_LEN + 32);
                let mut byte_buf = [0u8; 1];
                let mut started = false;
                loop {
                    let n = file
                        .read(&mut byte_buf)
                        .map_err(|_| "ERR_RF_UART_READ_FAILED")?;
                    if n == 0 {
                        return Err("ERR_RF_UART_READ_TIMEOUT");
                    }
                    let b = byte_buf[0];
                    if b == SLIP_END {
                        if started && !acc.is_empty() {
                            acc.push(SLIP_END);
                            return Ok(acc);
                        }
                        started = true;
                        acc.clear();
                        acc.push(SLIP_END);
                    } else if started {
                        if acc.len() > (ULTRA_MAX_WIRE_LEN * 2) + 16 {
                            return Err("ERR_RF_SLIP_OVERSIZED_FRAME");
                        }
                        acc.push(b);
                    }
                }
            }
        }
    }

    /// Transfiere tramas simuladas en el aire desde el transmisor hacia el receptor en pruebas
    pub fn transfer_simulated_air_to(&mut self, peer_rx: &mut Self) -> usize {
        let mut moved = 0;
        if let RfPhysicalBackend::SimulatedLoopback { tx_air_queue, .. } = &mut self.backend {
            if let RfPhysicalBackend::SimulatedLoopback { rx_air_queue, .. } = &mut peer_rx.backend {
                while let Some(pkt) = tx_air_queue.pop_front() {
                    rx_air_queue.push_back(pkt);
                    moved += 1;
                }
            }
        }
        moved
    }

    /// Sella y transmite una trama polimorfica Nexus-L2-UltraFrame por radio cruda sin IP
    pub fn transmit_ultra_l2_frame(
        &mut self,
        slot_override: Option<u64>,
        plaintext: &[u8],
    ) -> Result<(u64, usize), &'static str> {
        let slot = slot_override.unwrap_or_else(|| self.current_epoch_slot());
        let carrier_khz = self.fhss_hopper.channel_freq_khz_for_slot(slot)?;

        let mut entropy = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *entropy)
            .map_err(|_| "ERR_RF_CSPRNG")?;

        let mut wire_buf = [0u8; ULTRA_MAX_WIRE_LEN];
        let wire_len = self
            .l2_core
            .seal_ultra_frame(slot, plaintext, &entropy, &mut wire_buf)
            .map_err(|_| "ERR_ULTRA_L2_SEAL_FAILED")?;

        let slip_pkt = Self::slip_encode_frame(&wire_buf[..wire_len]);
        self.write_physical_frame(&slip_pkt)?;
        self.frames_transmitted += 1;
        Ok((carrier_khz, wire_len))
    }

    /// Recibe, verifica tiempo constante y descifra una trama Nexus-L2-UltraFrame desde el modem RF
    pub fn receive_ultra_l2_frame(
        &mut self,
        slot_override: Option<u64>,
    ) -> Result<(u64, Zeroizing<Vec<u8>>), &'static str> {
        let slot = slot_override.unwrap_or_else(|| self.current_epoch_slot());
        let carrier_khz = self.fhss_hopper.channel_freq_khz_for_slot(slot)?;

        let slip_pkt = self.read_physical_frame()?;
        let mut raw_l2 = Self::slip_decode_frame(&slip_pkt)?;
        if !(ULTRA_MIN_WIRE_LEN..=ULTRA_MAX_WIRE_LEN).contains(&raw_l2.len()) {
            return Err("ERR_RF_WIRE_BOUNDS_INVALID");
        }

        let plain_slice = self
            .l2_core
            .open_ultra_frame(slot, &mut raw_l2)
            .map_err(|e| match e {
                UltraFrameError::ReplayWindowViolation => "ERR_RF_L2_REPLAY_BLOCKED",
                UltraFrameError::AuthenticationTagFailed => "ERR_RF_L2_GCM_AUTH_FAILED",
                _ => "ERR_RF_L2_FRAME_REJECTED",
            })?;

        let recovered = Zeroizing::new(plain_slice.to_vec());
        self.frames_received += 1;
        Ok((carrier_khz, recovered))
    }

    /// Emite un bloque critico usando FEC Silencioso 2-de-4 (sobrevive a 50% perdida RF sin NACK)
    pub fn transmit_emcon_silent_fec_burst(
        &mut self,
        slot_override: Option<u64>,
        even_payload: &[u8],
    ) -> Result<u64, &'static str> {
        let fec = SilentFecEncodedGroup::encode_silent_emcon(even_payload)?;
        let slot = slot_override.unwrap_or_else(|| self.current_epoch_slot());
        let carrier = self.fhss_hopper.channel_freq_khz_for_slot(slot)?;

        for (tag, shard) in [
            (0x01u8, fec.shard_a.as_slice()),
            (0x02u8, fec.shard_b.as_slice()),
            (0x03u8, fec.parity_xor.as_slice()),
            (0x04u8, fec.parity_gf_rot.as_slice()),
        ] {
            let mut tagged_shard = Vec::with_capacity(1 + shard.len());
            tagged_shard.push(tag);
            tagged_shard.extend_from_slice(shard);
            let _ = self.transmit_ultra_l2_frame(Some(slot), &tagged_shard)?;
        }
        Ok(carrier)
    }
}
