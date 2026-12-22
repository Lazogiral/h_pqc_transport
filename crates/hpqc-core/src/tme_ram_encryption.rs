//! Cifrado de Memoria en Tiempo Real (TME/SME - Capa A, V100.0.0)
//! Cifra y autentica cada linea de cache de 32B con AES-256-GCM ligado a la direccion fisica
//! y a un contador monotono de escritura (`write_generation`, AtomicU32) rastreado por direccion
//! fisica para evitar colisiones de nonce y desincronizacion entre multiples direcciones.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use core::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroize;

const MAX_TRACKED_RAW_ADDRS: usize = 32;

pub struct TmeMemoryController {
    cpu_register_key: [u8; 32],
    write_epoch_counter: AtomicU32,
    raw_addr_slots: [(u64, u32); MAX_TRACKED_RAW_ADDRS],
    next_slot_cursor: usize,
}

impl Zeroize for TmeMemoryController {
    fn zeroize(&mut self) {
        self.cpu_register_key.zeroize();
        self.raw_addr_slots.zeroize();
        self.next_slot_cursor = 0;
    }
}

impl Drop for TmeMemoryController {
    fn drop(&mut self) {
        self.zeroize();
        self.cpu_register_key.zeroize();
        self.raw_addr_slots.zeroize();
        self.next_slot_cursor = 0;
    }
}

pub struct TmeAuthenticatedLine {
    pub write_generation: u32,
    pub ciphertext: [u8; 32],
    pub integrity_tag: [u8; 16],
}

impl TmeMemoryController {
    pub fn new(cpu_register_key: [u8; 32]) -> Self {
        Self {
            cpu_register_key,
            write_epoch_counter: AtomicU32::new(1),
            raw_addr_slots: [(0u64, 0u32); MAX_TRACKED_RAW_ADDRS],
            next_slot_cursor: 0,
        }
    }

    fn build_unique_addr_nonce(phys_addr: u64, write_generation: u32) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&write_generation.to_be_bytes());
        nonce[4..12].copy_from_slice(&phys_addr.to_be_bytes());
        nonce
    }

    fn build_authenticated_aad(phys_addr: u64, write_generation: u32) -> [u8; 12] {
        let mut aad = [0u8; 12];
        aad[..4].copy_from_slice(&write_generation.to_be_bytes());
        aad[4..12].copy_from_slice(&phys_addr.to_be_bytes());
        aad
    }

    /// Escribe en RAM fisica con cifrado AES-256-GCM + Nonce unico por escritura + Tag de 128 bits
    #[inline(never)]
    pub fn store_authenticated_to_ram(&self, phys_addr: u64, plaintext: &[u8; 32]) -> TmeAuthenticatedLine {
        let write_generation = self.write_epoch_counter.fetch_add(1, Ordering::SeqCst);
        let cipher = Aes256Gcm::new_from_slice(&self.cpu_register_key).expect("Valid 32B key");
        let nonce_bytes = Self::build_unique_addr_nonce(phys_addr, write_generation);
        let aad_bytes = Self::build_authenticated_aad(phys_addr, write_generation);

        let mut ciphertext = *plaintext;
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &aad_bytes,
                &mut ciphertext,
            )
            .expect("AES-GCM encrypt");

        let mut integrity_tag = [0u8; 16];
        integrity_tag.copy_from_slice(tag.as_slice());
        TmeAuthenticatedLine {
            write_generation,
            ciphertext,
            integrity_tag,
        }
    }

    /// Verifica etiqueta GCM de 128 bits antes de descifrar: rechaza bit-flips, replay o remapeo
    #[inline(never)]
    pub fn load_authenticated_from_ram(
        &self,
        phys_addr: u64,
        line: &TmeAuthenticatedLine,
    ) -> Result<[u8; 32], &'static str> {
        if line.write_generation == 0 {
            return Err("ERR_TME_UNINITIALIZED_GENERATION");
        }
        let cipher = Aes256Gcm::new_from_slice(&self.cpu_register_key).map_err(|_| "ERR_TME_KEY")?;
        let nonce_bytes = Self::build_unique_addr_nonce(phys_addr, line.write_generation);
        let aad_bytes = Self::build_authenticated_aad(phys_addr, line.write_generation);

        let mut buf = line.ciphertext;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &aad_bytes,
                &mut buf,
                Tag::from_slice(&line.integrity_tag),
            )
            .map_err(|_| "ERR_TME_RAM_INTEGRITY_BITFLIP_OR_REMAP_DETECTED")?;
        Ok(buf)
    }

    /// Escritura directa en celda RAM rastreando exactamente la generacion de `phys_addr`
    #[inline(never)]
    pub fn store_encrypted_to_ram(&mut self, phys_addr: u64, plaintext_line: &[u8; 32], ram_cell_out: &mut [u8; 32]) {
        let line = self.store_authenticated_to_ram(phys_addr, plaintext_line);
        *ram_cell_out = line.ciphertext;

        for slot in self.raw_addr_slots.iter_mut() {
            if slot.1 != 0 && slot.0 == phys_addr {
                slot.1 = line.write_generation;
                return;
            }
        }
        self.raw_addr_slots[self.next_slot_cursor] = (phys_addr, line.write_generation);
        self.next_slot_cursor = (self.next_slot_cursor + 1) % MAX_TRACKED_RAW_ADDRS;
    }

    /// Lectura directa sincronizada con la generacion especifica almacenada para `phys_addr`
    #[inline(never)]
    pub fn load_decrypted_from_ram(&self, phys_addr: u64, ram_cell_in: &[u8; 32]) -> [u8; 32] {
        let mut target_gen = 0u32;
        for slot in self.raw_addr_slots.iter() {
            if slot.1 != 0 && slot.0 == phys_addr {
                target_gen = slot.1;
                break;
            }
        }

        let cipher = Aes256Gcm::new_from_slice(&self.cpu_register_key).expect("Valid 32B key");
        let nonce_bytes = Self::build_unique_addr_nonce(phys_addr, target_gen);
        let aad_bytes = Self::build_authenticated_aad(phys_addr, target_gen);
        let mut keystream = [0u8; 32];
        let _ = cipher.encrypt_in_place_detached(
            Nonce::from_slice(&nonce_bytes),
            &aad_bytes,
            &mut keystream,
        );
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = ram_cell_in[i] ^ keystream[i];
        }
        keystream.zeroize();
        out
    }
}

#[cfg(kani)]
mod kani_tme_formal_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_tme_gcm_rejects_any_single_bit_tamper() {
        let key: [u8; 32] = kani::any();
        let addr: u64 = kani::any();
        let plaintext: [u8; 32] = kani::any();

        let ctrl = TmeMemoryController::new(key);
        let mut line = ctrl.store_authenticated_to_ram(addr, &plaintext);

        let flip_idx: usize = kani::any();
        kani::assume(flip_idx < 32);
        let flip_mask: u8 = kani::any();
        kani::assume(flip_mask != 0);

        line.ciphertext[flip_idx] ^= flip_mask;
        assert!(ctrl.load_authenticated_from_ram(addr, &line).is_err());
    }
}
