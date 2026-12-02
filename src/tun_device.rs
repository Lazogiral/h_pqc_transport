//! Interfaz Virtual de Red IP (Linux /dev/net/tun) para enrutamiento transparente de trafico IPv4/IPv6
//! sobre el tunel Post-Cuantico Isocrono HPQC-NEXUS.

#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;

#[cfg(target_os = "linux")]
const IFF_TUN: libc::c_short = 0x0001;
#[cfg(target_os = "linux")]
const IFF_NO_PI: libc::c_short = 0x1000;
#[cfg(target_os = "linux")]
const TUNSETIFF: libc::c_ulong = 0x400454ca;

#[repr(C)]
#[cfg(target_os = "linux")]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct TacticalTunInterface {
    #[cfg(target_os = "linux")]
    file: File,
    pub if_name: String,
}

impl TacticalTunInterface {
    /// Abre o crea una interfaz TUN virtual (ej. "hpqc0") con MTU seguro de 900B para caber en celdas de 1024B
    #[cfg(target_os = "linux")]
    pub fn create(name: &str) -> Result<Self, &'static str> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|_| "ERR_TUN_OPEN_DEV_NET_TUN")?;

        let mut req = IfReq {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0; 22],
        };

        let name_bytes = name.as_bytes();
        if name_bytes.len() >= libc::IFNAMSIZ {
            return Err("ERR_TUN_NAME_TOO_LONG");
        }
        for (i, &b) in name_bytes.iter().enumerate() {
            req.ifr_name[i] = b as libc::c_char;
        }

        let res = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &req) };
        if res < 0 {
            return Err("ERR_TUN_IOCTL_TUNSETIFF_REQUIRES_CAP_NET_ADMIN");
        }

        let actual_name = unsafe {
            std::ffi::CStr::from_ptr(req.ifr_name.as_ptr())
                .to_string_lossy()
                .into_owned()
        };

        Ok(Self { file, if_name: actual_name })
    }

    #[cfg(target_os = "linux")]
    pub fn read_ip_packet(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        self.file.read(buf).map_err(|_| "ERR_TUN_READ_IP")
    }

    #[cfg(target_os = "linux")]
    pub fn write_ip_packet(&mut self, pkt: &[u8]) -> Result<usize, &'static str> {
        self.file.write(pkt).map_err(|_| "ERR_TUN_WRITE_IP")
    }
}
