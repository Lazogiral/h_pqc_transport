use crate::ram_sentinel::CanaryProtectedSecret;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub struct DeadManWatchdog {
    secret: CanaryProtectedSecret,
    operator_pin_hash: [u8; 32],
    timeout: Duration,
    last_pulse: Instant,
    triggered: bool,
}

impl DeadManWatchdog {
    pub fn arm(secret: &[u8], operator_pin_hash: [u8; 32], timeout: Duration) -> Self {
        Self { secret: CanaryProtectedSecret::new(secret), operator_pin_hash, timeout, last_pulse: Instant::now(), triggered: false }
    }
    pub fn operator_heartbeat(&mut self, pin_hash: &[u8; 32]) -> Result<(), &'static str> {
        self.enforce_timeout();
        if self.triggered { return Err("ERR_DEAD_MAN_SWITCH_ALREADY_TRIGGERED"); }
        if pin_hash.ct_eq(&self.operator_pin_hash).unwrap_u8() != 1 {
            self.trigger_immediate_wipe();
            return Err("ERR_INVALID_OPERATOR_PULSE_WIPED");
        }
        self.last_pulse = Instant::now();
        Ok(())
    }
    pub fn enforce_timeout(&mut self) {
        if !self.triggered && self.last_pulse.elapsed() > self.timeout {
            self.trigger_immediate_wipe();
        }
    }
    pub fn trigger_immediate_wipe(&mut self) {
        self.secret.emergency_wipe_now();
        self.triggered = true;
    }
    pub fn read_active_secret(&mut self) -> Result<&[u8], &'static str> {
        self.enforce_timeout();
        if self.triggered { return Err("ERR_DEAD_MAN_SWITCH_TRIGGERED_WIPED"); }
        self.secret.access_secret()
    }
    pub fn is_wiped(&self) -> bool {
        self.triggered && self.secret.is_all_zeroed()
    }
}

/// Ejecuta autodestrucción criptográfica persistente en disco (3 pasadas + fsync + unlink)
/// cuando expira el Dead-Man Switch y el operador no confirma su identidad.
pub fn shred_vault_files_on_deadman_trigger(vault_paths: &[&str]) {
    use std::fs::{self, OpenOptions};
    use std::io::{Seek, SeekFrom, Write};

    let patterns = [0x00u8, 0xFFu8, 0xAAu8];
    for &path in vault_paths {
        if let Ok(meta) = fs::metadata(path) {
            let len = meta.len() as usize;
            if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
                for &pat in &patterns {
                    let buf = vec![pat; len.max(4096)];
                    let _ = file.seek(SeekFrom::Start(0));
                    let _ = file.write_all(&buf);
                    let _ = file.sync_all();
                }
            }
            let _ = fs::remove_file(path);
        }
    }
}
