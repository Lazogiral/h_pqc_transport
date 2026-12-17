//! Puente Serie USB-UART Agnostico al Hardware y Multi-OS (Linux /dev/ttyUSB* y Windows COM*)
//! HPQC-NEXUS V86.0.0 - Compatible con Lattice iCE40/ECP5, Xilinx Artix-7 y modo "sim".

use crate::fpga_uart_protocol::{fpga_golden_arx256_transform, FpgaCommand, FpgaUartFrame};
use crate::perimeter_lockdown::PerimeterAntiReplayGate;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;

pub struct FpgaSessionStatus {
    pub target_port: String,
    pub seed_loaded: bool,
    pub arx_verified_match: bool,
    pub digest_prefix: [u8; 4],
}

fn load_factory_key_strict(is_sim: bool) -> Result<([u8; 32], u64, u64), &'static str> {
    let factory_hex = match std::env::var("HPQC_DEVICE_FACTORY_KEY") {
        Ok(val) if val.trim().len() == 32 => val.trim().to_string(),
        _ if is_sim => "A3F19C4B28E705D671C8E4A93B52F019".to_string(),
        _ => return Err("ERR_MISSING_HPQC_DEVICE_FACTORY_KEY_FOR_PHYSICAL_HARDWARE"),
    };
    let hi = u64::from_str_radix(&factory_hex[0..16], 16).map_err(|_| "ERR_INVALID_FACTORY_KEY_HEX")?;
    let lo = u64::from_str_radix(&factory_hex[16..32], 16).map_err(|_| "ERR_INVALID_FACTORY_KEY_HEX")?;
    let mut factory_key = [0u8; 32];
    factory_key[0..8].copy_from_slice(&lo.to_le_bytes());
    factory_key[8..16].copy_from_slice(&hi.to_le_bytes());
    Ok((factory_key, hi, lo))
}

fn verify_probe_response_9b(resp: &[u8; 9], seq: u64, hi: u64, lo: u64) -> Result<bool, &'static str> {
    let state_byte = resp[0];
    if state_byte != 0xA1 && state_byte != 0x00 {
        return Err("ERR_FPGA_INVALID_PROBE_STATE_BYTE");
    }
    let tag_64 = ((state_byte as u64) ^ hi).wrapping_add(seq ^ lo);
    let expected_mac = (tag_64 ^ tag_64.rotate_left(32)).wrapping_add(0x9E37_79B9_7F4A_7C15);
    let recv_mac = u64::from_le_bytes(resp[1..9].try_into().unwrap());
    if recv_mac.to_le_bytes().ct_eq(&expected_mac.to_le_bytes()).unwrap_u8() != 1 {
        return Err("ERR_FPGA_PROBE_RESPONSE_MAC_SPOOFED");
    }
    Ok(state_byte == 0xA1)
}

#[cfg(target_os = "linux")]
pub fn open_hardware_serial_115200(device_path: &str) -> Result<std::fs::File, &'static str> {
    use std::ffi::CString;
    use std::os::unix::io::FromRawFd;
    let c_path = CString::new(device_path).map_err(|_| "ERR_SERIAL_INVALID_PATH")?;
    unsafe {
        let fd = libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_SYNC);
        if fd < 0 {
            return Err("ERR_SERIAL_PORT_OPEN_FAILED");
        }
        let mut tty: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut tty) != 0 {
            libc::close(fd);
            return Err("ERR_SERIAL_TCGETATTR_FAILED");
        }
        libc::cfmakeraw(&mut tty);
        libc::cfsetispeed(&mut tty, libc::B115200);
        libc::cfsetospeed(&mut tty, libc::B115200);
        tty.c_cflag |= libc::CLOCAL | libc::CREAD | libc::CS8;
        tty.c_cc[libc::VMIN] = 1;
        tty.c_cc[libc::VTIME] = 10;
        if libc::tcsetattr(fd, libc::TCSANOW, &tty) != 0 {
            libc::close(fd);
            return Err("ERR_SERIAL_TCSETATTR_FAILED");
        }
        Ok(std::fs::File::from_raw_fd(fd))
    }
}

#[cfg(target_os = "windows")]
pub fn open_hardware_serial_115200(com_port: &str) -> Result<std::fs::File, &'static str> {
    let clean = com_port.trim().trim_start_matches(r"\\.\");
    if !clean.to_ascii_uppercase().starts_with("COM") {
        return Err("ERR_WINDOWS_INVALID_COM_PORT");
    }
    let _ = std::process::Command::new("cmd")
        .args(["/C", &format!("mode {} BAUD=115200 PARITY=N DATA=8 STOP=1", clean)])
        .output();
    let win_dev = format!(r"\\.\{}", clean.to_ascii_uppercase());
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(win_dev)
        .map_err(|_| "ERR_WINDOWS_COM_OPEN_FAILED")
}

pub fn run_fpga_bridge_session(
    port: &str,
    auth_key: &[u8; 32],
    seed: &[u8; 32],
    context: &[u8; 32],
) -> Result<FpgaSessionStatus, &'static str> {
    let mut gate = PerimeterAntiReplayGate::new(256);
    let is_sim = port == "sim";
    let (factory_key, fk_hi, fk_lo) = load_factory_key_strict(is_sim)?;

    let base_seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let probe_seq = base_seq + 1;
    let wire_probe_factory = FpgaUartFrame {
        command: FpgaCommand::VerifyAntiReplaySeq,
        sequence: probe_seq,
        payload: Vec::new(),
    }
    .encode_wire(&factory_key)?;

    let wire_prov = FpgaUartFrame {
        command: FpgaCommand::ProvisionSessionMacKey,
        sequence: base_seq + 2,
        payload: auth_key[..16].to_vec(),
    }
    .encode_wire(&factory_key)?;

    let wire_seed = FpgaUartFrame {
        command: FpgaCommand::LoadEphemeralSeed,
        sequence: base_seq + 3,
        payload: seed.to_vec(),
    }
    .encode_wire(auth_key)?;

    let wire_exec = FpgaUartFrame {
        command: FpgaCommand::ExecuteArx256Core,
        sequence: base_seq + 4,
        payload: context.to_vec(),
    }
    .encode_wire(auth_key)?;

    let mut seed_copy = *seed;
    let golden_digest = fpga_golden_arx256_transform(&mut seed_copy, context);

    let hw_digest = if is_sim {
        let dec_p = FpgaUartFrame::decode_and_verify_wire(&wire_probe_factory, 50, &factory_key, &mut gate)?;
        assert_eq!(dec_p.command, FpgaCommand::VerifyAntiReplaySeq);
        let dec0 = FpgaUartFrame::decode_and_verify_wire(&wire_prov, 50, &factory_key, &mut gate)?;
        assert_eq!(dec0.command, FpgaCommand::ProvisionSessionMacKey);
        let dec1 = FpgaUartFrame::decode_and_verify_wire(&wire_seed, 50, auth_key, &mut gate)?;
        let dec2 = FpgaUartFrame::decode_and_verify_wire(&wire_exec, 50, auth_key, &mut gate)?;
        let mut s_arr = [0u8; 32];
        let mut c_arr = [0u8; 32];
        s_arr.copy_from_slice(&dec1.payload[..32]);
        c_arr.copy_from_slice(&dec2.payload[..32]);
        fpga_golden_arx256_transform(&mut s_arr, &c_arr)
    } else {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            let mut serial = open_hardware_serial_115200(port)?;
            serial.write_all(&wire_probe_factory).map_err(|_| "ERR_SERIAL_WRITE_PROBE")?;
            let _ = serial.flush();
            let mut probe_resp = [0u8; 9];
            let already_provisioned = if serial.read_exact(&mut probe_resp).is_ok() {
                verify_probe_response_9b(&probe_resp, probe_seq, fk_hi, fk_lo)?
            } else {
                false
            };

            if !already_provisioned {
                serial.write_all(&wire_prov).map_err(|_| "ERR_SERIAL_WRITE_PROVISION")?;
                let _ = serial.flush();
                std::thread::sleep(std::time::Duration::from_millis(2));
            }

            serial.write_all(&wire_seed).map_err(|_| "ERR_SERIAL_WRITE_SEED")?;
            let _ = serial.flush();
            std::thread::sleep(std::time::Duration::from_millis(2));

            serial.write_all(&wire_exec).map_err(|_| "ERR_SERIAL_WRITE_EXEC")?;
            let _ = serial.flush();

            let mut resp = [0u8; 32];
            serial.read_exact(&mut resp).map_err(|_| "ERR_SERIAL_READ_DIGEST")?;
            resp
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            return Err("ERR_SERIAL_UNSUPPORTED_OS");
        }
    };

    if hw_digest != golden_digest {
        return Err("ERR_FPGA_SILICON_DIVERGENCE_DETECTED");
    }
    let mut pref = [0u8; 4];
    pref.copy_from_slice(&hw_digest[..4]);
    Ok(FpgaSessionStatus {
        target_port: port.to_string(),
        seed_loaded: true,
        arx_verified_match: true,
        digest_prefix: pref,
    })
}

pub fn trigger_fpga_emergency_purge(port: &str, auth_key: &[u8; 32]) -> Result<bool, &'static str> {
    let mut gate = PerimeterAntiReplayGate::new(256);
    let purge_seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 10;
    let wire_purge = FpgaUartFrame {
        command: FpgaCommand::EmergencyZeroizePurge,
        sequence: purge_seq,
        payload: Vec::new(),
    }
    .encode_wire(auth_key)?;
    if port == "sim" {
        let dec = FpgaUartFrame::decode_and_verify_wire(&wire_purge, 25, auth_key, &mut gate)?;
        Ok(dec.command == FpgaCommand::EmergencyZeroizePurge)
    } else {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            let mut serial = open_hardware_serial_115200(port)?;
            serial.write_all(&wire_purge).map_err(|_| "ERR_SERIAL_WRITE_PURGE")?;
            let _ = serial.flush();
            Ok(true)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err("ERR_SERIAL_UNSUPPORTED_OS")
        }
    }
}
