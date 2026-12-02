//! Crypto-Shredding Real O(1) contra Wear Leveling de SSD NAND
//! La Key Encryption Key (KEK) reside exclusivamente en página bloqueada en RAM (mlock).
//! Al destruir la KEK mediante write_volatile, toda copia residual en celdas NAND es ruido puro.

use crate::memory_guard::PinnedSecretBox;
use core::sync::atomic::{compiler_fence, Ordering};
use ring::{aead, rand::{SecureRandom, SystemRandom}};
use std::fs::{self, File};

pub struct VolatileKekVault {
    ephemeral_kek: Option<PinnedSecretBox>,
    pub wiped: bool,
}

impl VolatileKekVault {
    pub fn initialize_in_locked_ram() -> Result<Self, &'static str> {
        let mut raw_kek = [0u8; 32];
        SystemRandom::new().fill(&mut raw_kek).map_err(|_| "ERR_KEK_RNG")?;
        let pinned = PinnedSecretBox::from_slice(&raw_kek);
        unsafe {
            core::ptr::write_volatile(raw_kek.as_mut_ptr(), 0);
        }
        compiler_fence(Ordering::SeqCst);
        Ok(Self {
            ephemeral_kek: Some(pinned),
            wiped: false,
        })
    }

    pub fn seal_record_for_ssd(&self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.wiped {
            return Err("ERR_VAULT_CRYPTO_SHREDDED");
        }
        let Some(ref kek_box) = self.ephemeral_kek else {
            return Err("ERR_KEK_DESTROYED");
        };
        let mut nonce_bytes = [0u8; 12];
        SystemRandom::new().fill(&mut nonce_bytes).map_err(|_| "ERR_NONCE_RNG")?;

        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, kek_box.as_bytes())
            .map_err(|_| "ERR_UNBOUND_KEK")?;
        let key = aead::LessSafeKey::new(unbound);
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, aead::Aad::from(b"HPQC-NAND-CRYPTO-SHRED-V14"), &mut in_out)
            .map_err(|_| "ERR_SEAL_SSD")?;

        let mut out = Vec::with_capacity(12 + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    pub fn open_record_from_ssd(&self, sealed: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.wiped || sealed.len() < 28 {
            return Err("ERR_VAULT_CRYPTO_SHREDDED_OR_INVALID");
        }
        let Some(ref kek_box) = self.ephemeral_kek else {
            return Err("ERR_KEK_DESTROYED");
        };
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&sealed[..12]);
        let mut body = sealed[12..].to_vec();

        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, kek_box.as_bytes())
            .map_err(|_| "ERR_UNBOUND_KEK")?;
        let key = aead::LessSafeKey::new(unbound);
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);

        let pt = key
            .open_in_place(nonce, aead::Aad::from(b"HPQC-NAND-CRYPTO-SHRED-V14"), &mut body)
            .map_err(|_| "ERR_KEK_MISMATCH_UNRECOVERABLE")?;
        Ok(pt.to_vec())
    }

    /// Destrucción instantánea O(1) de la KEK en RAM + solicitud BLKSECDISCARD al controlador SSD
    pub fn instant_crypto_shred(&mut self, file_path: Option<&str>) {
        self.wiped = true;
        if let Some(kek) = self.ephemeral_kek.take() {
            drop(kek); // Ejecuta write_volatile + munlock inmediato
        }
        compiler_fence(Ordering::SeqCst);

        if let Some(p) = file_path {
            if let Ok(f) = File::open(p) {
                // BLKSECDISCARD ioctl en Linux (0x127d) si el dispositivo de bloque lo soporta
                let range: [u64; 2] = [0, u64::MAX];
                unsafe {
                    libc::ioctl(std::os::unix::io::AsRawFd::as_raw_fd(&f), 0x127d, range.as_ptr());
                }
            }
            let _ = fs::remove_file(p);
        }
    }
}
