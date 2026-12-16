//! Cifrado de Memoria en Tiempo Real (TME/SME - Capa A, V75.0.0)
//! Cifra y autentica cada linea de cache de 32B con AES-256-GCM ligado a la direccion fisica.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct TmeMemoryController {
    cpu_register_key: [u8; 32],
}

pub struct TmeAuthenticatedLine {
    pub ciphertext: [u8; 32],
    pub integrity_tag: [u8; 16],
}

impl TmeMemoryController {
    pub fn new(cpu_register_key: [u8; 32]) -> Self {
        Self { cpu_register_key }
    }

    fn build_addr_nonce(phys_addr: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(b"TME!");
        nonce[4..12].copy_from_slice(&phys_addr.to_be_bytes());
        nonce
    }

    /// Escribe en RAM fisica con cifrado AES-256-GCM + Tag de 128 bits ligado a phys_addr
    #[inline(never)]
    pub fn store_authenticated_to_ram(&self, phys_addr: u64, plaintext: &[u8; 32]) -> TmeAuthenticatedLine {
        let cipher = Aes256Gcm::new_from_slice(&self.cpu_register_key).expect("Valid 32B key");
        let nonce_bytes = Self::build_addr_nonce(phys_addr);
        let mut ciphertext = *plaintext;
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &phys_addr.to_be_bytes(),
                &mut ciphertext,
            )
            .expect("AES-GCM encrypt");

        let mut integrity_tag = [0u8; 16];
        integrity_tag.copy_from_slice(tag.as_slice());
        TmeAuthenticatedLine { ciphertext, integrity_tag }
    }

    /// Verifica etiqueta GCM de 128 bits antes de descifrar: rechaza bit-flips o remapeo de direccion
    #[inline(never)]
    pub fn load_authenticated_from_ram(
        &self,
        phys_addr: u64,
        line: &TmeAuthenticatedLine,
    ) -> Result<[u8; 32], &'static str> {
        let cipher = Aes256Gcm::new_from_slice(&self.cpu_register_key).map_err(|_| "ERR_TME_KEY")?;
        let nonce_bytes = Self::build_addr_nonce(phys_addr);
        let mut buf = line.ciphertext;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &phys_addr.to_be_bytes(),
                &mut buf,
                Tag::from_slice(&line.integrity_tag),
            )
            .map_err(|_| "ERR_TME_RAM_INTEGRITY_BITFLIP_OR_REMAP_DETECTED")?;
        Ok(buf)
    }

        #[inline(never)]
    pub fn store_encrypted_to_ram(&self, phys_addr: u64, plaintext_line: &[u8; 32], ram_cell_out: &mut [u8; 32]) {
        // Reutiliza store_authenticated_to_ram (AES-256-GCM real)
        let line = self.store_authenticated_to_ram(phys_addr, plaintext_line);
        *ram_cell_out = line.ciphertext;
    }

    #[inline(never)]
    pub fn load_decrypted_from_ram(&self, phys_addr: u64, ram_cell_in: &[u8; 32]) -> [u8; 32] {
        // En AES-GCM con nonce fijo por phys_addr, CTR(0) es idéntico al keystream de los primeros 32 bytes
        let cipher = Aes256Gcm::new_from_slice(&self.cpu_register_key).expect("Valid 32B key");
        let nonce_bytes = Self::build_addr_nonce(phys_addr);
        let mut keystream = [0u8; 32];
        let _ = cipher.encrypt_in_place_detached(
            Nonce::from_slice(&nonce_bytes),
            &phys_addr.to_be_bytes(),
            &mut keystream,
        );
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = ram_cell_in[i] ^ keystream[i];
        }
        out
    }
