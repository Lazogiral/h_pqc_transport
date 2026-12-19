//! Centinela Anti-Cold-Boot y Proteccion de Canarios en RAM (HPQC-NEXUS V91.0.0)
//! Detecta manipulacion fisica de memoria, depuradores (TracerPid) o volcado en frio y destruye el secreto.

use core::sync::atomic::{compiler_fence, Ordering};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const CANARY_FRONT_MAGIC: [u8; 16] = [
    0x48, 0x50, 0x51, 0x43, 0x5F, 0x43, 0x41, 0x4E,
    0x41, 0x52, 0x59, 0x5F, 0x46, 0x30, 0x31, 0x39,
];

const CANARY_BACK_MAGIC: [u8; 16] = [
    0x9E, 0x37, 0x79, 0xB9, 0x7F, 0x4A, 0x7C, 0x15,
    0xD1, 0xB5, 0x4A, 0x32, 0xD1, 0x92, 0xED, 0x03,
];

pub fn forensic_7pass_ram_shred(target: &mut [u8]) {
    let patterns: [u8; 7] = [0x00, 0xFF, 0x55, 0xAA, 0x92, 0x49, 0x00];
    for pat in patterns {
        for byte in target.iter_mut() {
            unsafe {
                core::ptr::write_volatile(byte, pat);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
    target.zeroize();
}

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
    front_canary: u64,
    secret_bytes: Zeroizing<Vec<u8>>,
    back_canary: u64,
}

impl CanaryProtectedSecret {
    pub fn new(secret: &[u8]) -> Self {
        Self {
            front_canary: 0x9E37_79B9_7F4A_7C15,
            secret_bytes: Zeroizing::new(secret.to_vec()),
            back_canary: 0xD1B5_4A32_D192_ED03,
        }
    }

    pub fn inject_adjacent_memory_corruption_for_test(&mut self) {
        self.back_canary ^= 0xDEAD_BEEF_CAFE_BABE;
    }

    pub fn access_secret(&mut self) -> Result<&[u8], &'static str> {
        if self.front_canary != 0x9E37_79B9_7F4A_7C15 || self.back_canary != 0xD1B5_4A32_D192_ED03 {
            self.emergency_wipe_now();
            return Err("ERR_MEMORY_CANARY_BREACH_WIPED");
        }
        Ok(&self.secret_bytes)
    }

    pub fn emergency_wipe_now(&mut self) {
        self.front_canary = 0;
        self.back_canary = 0;
        forensic_7pass_ram_shred(&mut self.secret_bytes);
    }

    pub fn is_all_zeroed(&self) -> bool {
        self.front_canary == 0 && self.back_canary == 0 && self.secret_bytes.iter().all(|&b| b == 0)
    }
}

pub struct ColdBootRamSentinel {
    front_canary: [u8; 16],
    ephemeral_mask_key: [u8; 32],
    nonce: [u8; 12],
    sealed_secret: Vec<u8>,
    back_canary: [u8; 16],
    purged: bool,
}

impl Drop for ColdBootRamSentinel {
    fn drop(&mut self) {
        self.front_canary.zeroize();
        self.ephemeral_mask_key.zeroize();
        self.nonce.zeroize();
        self.sealed_secret.zeroize();
        self.back_canary.zeroize();
    }
}

impl ColdBootRamSentinel {
    pub fn seal_in_ram(plaintext_secret: &[u8]) -> Result<Self, &'static str> {
        let rng = SystemRandom::new();
        let mut ephemeral_mask_key = [0u8; 32];
        let mut nonce = [0u8; 12];
        rng.fill(&mut ephemeral_mask_key).map_err(|_| "ERR_SENTINEL_RNG_KEY")?;
        rng.fill(&mut nonce).map_err(|_| "ERR_SENTINEL_RNG_NONCE")?;

        let unbound = UnboundKey::new(&AES_256_GCM, &ephemeral_mask_key).map_err(|_| "ERR_SENTINEL_KEY")?;
        let cipher = LessSafeKey::new(unbound);

        let mut aad_bytes = [0u8; 32];
        aad_bytes[0..16].copy_from_slice(&CANARY_FRONT_MAGIC);
        aad_bytes[16..32].copy_from_slice(&CANARY_BACK_MAGIC);

        let mut buf = plaintext_secret.to_vec();
        cipher
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&aad_bytes), &mut buf)
            .map_err(|_| "ERR_SENTINEL_SEAL")?;

        Ok(Self {
            front_canary: CANARY_FRONT_MAGIC,
            ephemeral_mask_key,
            nonce,
            sealed_secret: buf,
            back_canary: CANARY_BACK_MAGIC,
            purged: false,
        })
    }

    pub fn on_voltage_drop_or_cryo_alert(&mut self, millivolts: u32, temp_celsius: i16) -> bool {
        if millivolts < 2950 || temp_celsius < 5 {
            self.emergency_purge_ram_key();
            return true;
        }
        false
    }

    pub fn emergency_purge_ram_key(&mut self) {
        self.purged = true;
        self.front_canary = [0xDE; 16];
        self.back_canary = [0xAD; 16];
        forensic_7pass_ram_shred(&mut self.ephemeral_mask_key);
        forensic_7pass_ram_shred(&mut self.sealed_secret);
    }

    pub fn emergency_purge_canaries(&mut self) {
        self.emergency_purge_ram_key();
    }

    pub fn unseal_temporarily(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let front_ok = self.front_canary.ct_eq(&CANARY_FRONT_MAGIC).unwrap_u8() == 1;
        let back_ok = self.back_canary.ct_eq(&CANARY_BACK_MAGIC).unwrap_u8() == 1;
        if self.purged || !front_ok || !back_ok {
            return Err("ERR_COLD_BOOT_SENTINEL_PURGED");
        }

        let unbound = UnboundKey::new(&AES_256_GCM, &self.ephemeral_mask_key).map_err(|_| "ERR_SENTINEL_KEY")?;
        let cipher = LessSafeKey::new(unbound);

        let mut aad_bytes = [0u8; 32];
        aad_bytes[0..16].copy_from_slice(&self.front_canary);
        aad_bytes[16..32].copy_from_slice(&self.back_canary);

        let mut buf = self.sealed_secret.clone();
        let plain = cipher
            .open_in_place(Nonce::assume_unique_for_key(self.nonce), Aad::from(&aad_bytes), &mut buf)
            .map_err(|_| "ERR_COLD_BOOT_GCM_TAMPER_DETECTED")?;

        Ok(Zeroizing::new(plain.to_vec()))
    }
}
