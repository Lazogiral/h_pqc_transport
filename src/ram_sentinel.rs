use crate::memory_guard::{lock_secret_slice, wipe_and_unlock_secret_slice};
use subtle::ConstantTimeEq;

const CANARY_MAGIC: [u8; 16] = *b"HPQC_V7_CANARY!!";

pub fn harden_anti_debug_process() -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                return Err("ERR_PR_SET_DUMPABLE_FAILED");
            }
        }
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(val) = line.strip_prefix("TracerPid:") {
                    if val.trim().parse::<u32>().unwrap_or(0) != 0 {
                        return Err("ERR_ACTIVE_DEBUGGER_TRACER_DETECTED");
                    }
                }
            }
        }
    }
    Ok(())
}

pub struct CanaryProtectedSecret {
    region: Box<[u8]>,
    secret_len: usize,
    wiped: bool,
}

impl CanaryProtectedSecret {
    pub fn new(secret: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(32 + secret.len());
        buf.extend_from_slice(&CANARY_MAGIC);
        buf.extend_from_slice(secret);
        buf.extend_from_slice(&CANARY_MAGIC);
        let boxed = buf.into_boxed_slice();
        let _ = lock_secret_slice(&boxed);
        Self { region: boxed, secret_len: secret.len(), wiped: false }
    }
    pub fn access_secret(&mut self) -> Result<&[u8], &'static str> {
        if self.wiped { return Err("ERR_SECRET_ALREADY_WIPED"); }
        let pre_ok = self.region[..16].ct_eq(&CANARY_MAGIC).unwrap_u8() == 1;
        let post_ok = self.region[16 + self.secret_len..].ct_eq(&CANARY_MAGIC).unwrap_u8() == 1;
        if !pre_ok || !post_ok {
            self.emergency_wipe_now();
            return Err("ERR_MEMORY_CANARY_BREACH_WIPED");
        }
        Ok(&self.region[16..16 + self.secret_len])
    }
    pub fn inject_adjacent_memory_corruption_for_test(&mut self) {
        self.region[0] ^= 0xFF;
    }
    pub fn emergency_wipe_now(&mut self) {
        wipe_and_unlock_secret_slice(&mut self.region);
        self.wiped = true;
    }
    pub fn is_all_zeroed(&self) -> bool {
        self.region.iter().all(|&b| b == 0x00)
    }
}

impl Drop for CanaryProtectedSecret {
    fn drop(&mut self) {
        if !self.wiped { self.emergency_wipe_now(); }
    }
}
