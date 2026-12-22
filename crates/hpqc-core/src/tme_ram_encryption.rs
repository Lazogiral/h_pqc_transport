//! Cifrado de Memoria en Tiempo Real (TME/SME - Capa A, V106.0.0)
//! - Nonce unico de 96 bits [32b write_generation | 64b phys_addr] con bloqueo duro anti-wrap-around.
//! - Rechazo explicito (sin fallback silencioso a gen=0) si una direccion no esta registrada.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use core::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroize;

const MAX_TRACKED_RAW_ADDRS: usize = 32;
const MAX_SAFE_WRITE_GENERATION: u32 = u32::MAX - 2;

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

    fn reserve_non_wrapping_generation(&self) -> Result<u32, &'static str> {
        let current = self.write_epoch_counter.load(Ordering::SeqCst);
        if current >= MAX_SAFE_WRITE_GENERATION {
            return Err("ERR_TME_NONCE_COUNTER_EXHAUSTED_REKEY_REQUIRED");
        }
        let gen = self.write_epoch_counter.fetch_add(1, Ordering::SeqCst);
        if gen == 0 || gen >= MAX_SAFE_WRITE_GENERATION {
            self.write_epoch_counter.store(MAX_SAFE_WRITE_GENERATION, Ordering::SeqCst);
            return Err("ERR_TME_NONCE_COUNTER_EXHAUSTED_REKEY_REQUIRED");
        }
        Ok(gen)
    }

    /// Escritura autenticada fallible con proteccion estricta contra wrap-around del contador
    #[inline(never)]
    pub fn try_store_authenticated_to_ram(
        &self,
        phys_addr: u64,
        plaintext: &[u8; 32],
    ) -> Result<TmeAuthenticatedLine, &'static str> {
        let write_generation = self.reserve_non_wrapping_generation()?;
        let cipher = Aes256Gcm::new_from_slice(&self.cpu_register_key).map_err(|_| "ERR_TME_KEY")?;
        let nonce_bytes = Self::build_unique_addr_nonce(phys_addr, write_generation);
        let aad_bytes = Self::build_authenticated_aad(phys_addr, write_generation);

        let mut ciphertext = *plaintext;
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &aad_bytes,
                &mut ciphertext,
            )
            .map_err(|_| "ERR_TME_ENCRYPT")?;

        let mut integrity_tag = [0u8; 16];
        integrity_tag.copy_from_slice(tag.as_slice());
        Ok(TmeAuthenticatedLine {
            write_generation,
            ciphertext,
            integrity_tag,
        })
    }

    #[inline(never)]
    pub fn store_authenticated_to_ram(&self, phys_addr: u64, plaintext: &[u8; 32]) -> TmeAuthenticatedLine {
        self.try_store_authenticated_to_ram(phys_addr, plaintext)
            .expect("TME key rotation required before 2^32 writes")
    }

    #[inline(never)]
    pub fn load_authenticated_from_ram(
        &self,
        phys_addr: u64,
        line: &TmeAuthenticatedLine,
    ) -> Result<[u8; 32], &'static str> {
        if line.write_generation == 0 || line.write_generation >= MAX_SAFE_WRITE_GENERATION {
            return Err("ERR_TME_INVALID_OR_EXPIRED_GENERATION");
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

    /// Lectura fallible que rechaza direcciones no rastreadas o desalojadas (nunca usa gen=0)
    #[inline(never)]
    pub fn try_load_decrypted_from_ram(
        &self,
        phys_addr: u64,
        ram_cell_in: &[u8; 32],
    ) -> Result<[u8; 32], &'static str> {
        let mut target_gen = None;
        for slot in self.raw_addr_slots.iter() {
            if slot.1 != 0 && slot.0 == phys_addr {
                target_gen = Some(slot.1);
                break;
            }
        }
        let gen = target_gen.ok_or("ERR_TME_UNTRACKED_OR_EVICTED_PHYSICAL_ADDRESS")?;

        let cipher = Aes256Gcm::new_from_slice(&self.cpu_register_key).map_err(|_| "ERR_TME_KEY")?;
        let nonce_bytes = Self::build_unique_addr_nonce(phys_addr, gen);
        let aad_bytes = Self::build_authenticated_aad(phys_addr, gen);
        let mut keystream = [0u8; 32];
        cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad_bytes, &mut keystream)
            .map_err(|_| "ERR_TME_KEYSTREAM")?;
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = ram_cell_in[i] ^ keystream[i];
        }
        keystream.zeroize();
        Ok(out)
    }

    #[inline(never)]
    pub fn load_decrypted_from_ram(&self, phys_addr: u64, ram_cell_in: &[u8; 32]) -> [u8; 32] {
        self.try_load_decrypted_from_ram(phys_addr, ram_cell_in)
            .expect("TME physical address not tracked or evicted; use authenticated TME lines")
    }
}
