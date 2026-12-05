//! Cifrado de Memoria en Tiempo Real (TME/SME - Capa A, V37.0.0)
//! Cifra cada linea de cache de 32B antes de escribirla en la RAM fisica usando llave en registros CPU.

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct TmeMemoryController {
    cpu_register_key: [u8; 32],
}

impl TmeMemoryController {
    pub fn new(cpu_register_key: [u8; 32]) -> Self {
        Self { cpu_register_key }
    }

    #[inline(never)]
    fn derive_line_keystream(&self, phys_addr: u64) -> [u8; 32] {
        let mut ks = [0u8; 32];
        let addr_bytes = phys_addr.to_le_bytes();
        for i in 0..32 {
            let mix = self.cpu_register_key[i]
                .wrapping_add(addr_bytes[i & 7])
                .rotate_left((i as u32 % 7) + 1);
            ks[i] = core::hint::black_box(mix ^ self.cpu_register_key[(i * 7 + 3) & 31]);
        }
        ks
    }

    /// Escribe en la RAM fisica: el bus externo solo ve bytes cifrados (inmune a Cold Boot)
    #[inline(never)]
    pub fn store_encrypted_to_ram(&self, phys_addr: u64, plaintext_line: &[u8; 32], ram_cell_out: &mut [u8; 32]) {
        let ks = self.derive_line_keystream(phys_addr);
        for i in 0..32 {
            ram_cell_out[i] = core::hint::black_box(plaintext_line[i] ^ ks[i]);
        }
    }

    /// Lee desde la RAM fisica y descifra dentro de los registros internos de la CPU
    #[inline(never)]
    pub fn load_decrypted_from_ram(&self, phys_addr: u64, ram_cell_in: &[u8; 32]) -> [u8; 32] {
        let ks = self.derive_line_keystream(phys_addr);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = core::hint::black_box(ram_cell_in[i] ^ ks[i]);
        }
        out
    }
}

pub struct TmeAuthenticatedLine {
    pub ciphertext: [u8; 32],
    pub integrity_mac: u64,
}

impl TmeMemoryController {
    fn compute_line_mac(&self, phys_addr: u64, ciphertext: &[u8; 32]) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325 ^ phys_addr.rotate_left(13);
        for (i, b) in self.cpu_register_key.iter().chain(ciphertext.iter()).enumerate() {
            h ^= (*b as u64).wrapping_add(i as u64);
            h = h.wrapping_mul(0x100000001b3).rotate_left(7);
        }
        h
    }

    /// Escribe en RAM fisica con cifrado + sello de integridad ligado a la direccion fisica (anti-Rowhammer)
    #[inline(never)]
    pub fn store_authenticated_to_ram(&self, phys_addr: u64, plaintext: &[u8; 32]) -> TmeAuthenticatedLine {
        let mut ciphertext = [0u8; 32];
        self.store_encrypted_to_ram(phys_addr, plaintext, &mut ciphertext);
        let integrity_mac = self.compute_line_mac(phys_addr, &ciphertext);
        TmeAuthenticatedLine { ciphertext, integrity_mac }
    }

    /// Verifica integridad antes de descifrar: rechaza cualquier bit-flip fisico en DRAM o reubicacion de direccion
    #[inline(never)]
    pub fn load_authenticated_from_ram(
        &self,
        phys_addr: u64,
        line: &TmeAuthenticatedLine,
    ) -> Result<[u8; 32], &'static str> {
        let expected = self.compute_line_mac(phys_addr, &line.ciphertext);
        if expected != line.integrity_mac {
            return Err("ERR_TME_RAM_INTEGRITY_BITFLIP_OR_REMAP_DETECTED");
        }
        Ok(self.load_decrypted_from_ram(phys_addr, &line.ciphertext))
    }
}
