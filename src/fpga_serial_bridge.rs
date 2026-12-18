//! Puente Serie USB-UART Agnostico al Hardware y Multi-OS (Linux /dev/ttyUSB* y Windows COM*)
//! HPQC-NEXUS V89.0.0 - Compatible con Lattice iCE40/ECP5, Xilinx Artix-7 y modo "sim".

use crate::fpga_uart_protocol::{fpga_golden_arx256_transform, FpgaCommand, FpgaUartFrame};
use crate::perimeter_lockdown::PerimeterAntiReplayGate;
use std::io::{Read, Write};

pub struct FpgaSessionStatus {
    pub target_port: String,
    pub seed_loaded: bool,
    pub arx_verified_match: bool,
    pub digest_prefix: [u8; 4],
}

fn load_factory_key_strict(is_sim: bool) -> Result<[u8; 32], &'static str> {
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
    Ok(factory_key)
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
    let factory_key = load_factory_key_strict(is_sim)?;

    let base_seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // 1. Provision inicial autenticada contra DEVICE_FACTORY_KEY (requiere placa recien reiniciada o purgada)
    let wire_prov = FpgaUartFrame {
        command: FpgaCommand::ProvisionSessionMacKey,
        sequence: base_seq + 1,
        payload: auth_key[..16].to_vec(),
    }
    .encode_wire(&factory_key)?;

    // 2. Carga de semilla efimera de 256 bits autenticada con la nueva llave de sesion
    let wire_seed = FpgaUartFrame {
        command: FpgaCommand::LoadEphemeralSeed,
        sequence: base_seq + 2,
        payload: seed.to_vec(),
    }
    .encode_wire(auth_key)?;

    // 3. Ejecucion del nucleo ARX-256 en silicio
    let wire_exec = FpgaUartFrame {
        command: FpgaCommand::ExecuteArx256Core,
        sequence: base_seq + 3,
        payload: context.to_vec(),
    }
    .encode_wire(auth_key)?;

    let mut seed_copy = *seed;
    let golden_digest = fpga_golden_arx256_transform(&mut seed_copy, context);

    let hw_digest = if is_sim {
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
            serial.write_all(&wire_prov).map_err(|_| "ERR_SERIAL_WRITE_PROVISION")?;
            let _ = serial.flush();
            std::thread::sleep(std::time::Duration::from_millis(2));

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
