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

/// Centinela de RAM Anti-Cold-Boot (V26.0.0 - Punto C)
/// Mantiene secretos PQC cifrados en RAM y purga la clave ante caída de tensión o nitrógeno líquido (< 5°C).
pub struct ColdBootRamSentinel {
    ephemeral_ram_key: zeroize::Zeroizing<[u8; 32]>,
    sealed_secret: Vec<u8>,
    nonce: [u8; 12],
    armed: bool,
}

impl ColdBootRamSentinel {
    pub fn seal_in_ram(plaintext_secret: &[u8]) -> Result<Self, &'static str> {
        use ring::{aead, rand::{SecureRandom, SystemRandom}};
        let mut key_bytes = zeroize::Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 12];
        let rng = SystemRandom::new();
        rng.fill(&mut *key_bytes).map_err(|_| "ERR_RNG")?;
        rng.fill(&mut nonce).map_err(|_| "ERR_RNG")?;

        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*key_bytes).map_err(|_| "ERR_KEY")?;
        let key = aead::LessSafeKey::new(unbound);
        let mut buf = plaintext_secret.to_vec();
        key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(b"HPQC-RAM-SENTINEL"), &mut buf)
            .map_err(|_| "ERR_SEAL")?;

        Ok(Self { ephemeral_ram_key: key_bytes, sealed_secret: buf, nonce, armed: true })
    }

    pub fn on_voltage_drop_or_cryo_alert(&mut self, millivolts: u32, temp_celsius: i16) -> bool {
        if millivolts < 2950 || temp_celsius < 5 {
            self.emergency_purge_ram_key();
            return true;
        }
        false
    }

    pub fn emergency_purge_ram_key(&mut self) {
        use zeroize::Zeroize;
        self.ephemeral_ram_key.zeroize();
        self.sealed_secret.zeroize();
        self.armed = false;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    pub fn unseal_temporarily(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {
        use ring::aead;
        if !self.armed { return Err("ERR_COLD_BOOT_SENTINEL_PURGED"); }
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*self.ephemeral_ram_key).map_err(|_| "ERR_KEY")?;
        let key = aead::LessSafeKey::new(unbound);
        let mut buf = self.sealed_secret.clone();
        let pt = key.open_in_place(aead::Nonce::assume_unique_for_key(self.nonce), aead::Aad::from(b"HPQC-RAM-SENTINEL"), &mut buf)
            .map_err(|_| "ERR_RAM_TAMPER_OR_FREEZE_CORRUPTION")?;
        Ok(zeroize::Zeroizing::new(pt.to_vec()))
    }
}

/// Sobrescritura forense de RAM en 7 pasadas destructivas (aleatorio + patrones complementarios + ceros)
/// para anular remanencia fisica ante congelacion con nitrogeno liquido (Cold Boot).
pub fn forensic_7pass_ram_shred(target: &mut [u8]) {
    let rng = ring::rand::SystemRandom::new();
    let patrones: [u8; 4] = [0xFF, 0x00, 0xAA, 0x55];
    for pass in 0..7usize {
        if pass == 0 || pass == 5 {
            let _ = ring::rand::SecureRandom::fill(&rng, target);
        } else if pass == 6 {
            for b in target.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0x00); }
            }
        } else {
            let pat = patrones[(pass - 1) % patrones.len()];
            for b in target.iter_mut() {
                unsafe { core::ptr::write_volatile(b, pat); }
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}
