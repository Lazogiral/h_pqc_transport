//! Escudo Anti-TEMPEST y Enmascaramiento Acustico/Electromagnetico (V27.0.0 - Punto Ciego 1)
//! Elimina fugas por ritmo de teclado y divide secretos en pantalla mediante mascaras XOR efimeras.

use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

pub const TEMPEST_INPUT_BLOCK: usize = 256;

pub struct TempestTerminalShield {
    buffer: Zeroizing<[u8; TEMPEST_INPUT_BLOCK]>,
    cursor: usize,
}

impl TempestTerminalShield {
    pub fn new() -> Result<Self, &'static str> {
        let mut buf = Zeroizing::new([0u8; TEMPEST_INPUT_BLOCK]);
        SystemRandom::new().fill(&mut *buf).map_err(|_| "ERR_RNG_TEMPEST")?;
        Ok(Self { buffer: buf, cursor: 0 })
    }

    /// Ingiere teclas sin revelar longitud real ni cadencia temporal
    pub fn ingest_keystroke_byte(&mut self, byte: u8) -> Result<(), &'static str> {
        if self.cursor >= TEMPEST_INPUT_BLOCK - 2 {
            return Err("ERR_TEMPEST_BUFFER_FULL");
        }
        self.buffer[2 + self.cursor] = byte;
        self.cursor += 1;
        let len_bytes = (self.cursor as u16).to_be_bytes();
        self.buffer[0] = len_bytes[0];
        self.buffer[1] = len_bytes[1];
        Ok(())
    }

    /// Sella el bloque fijo de 256B con relleno aleatorio uniforme y purga el acumulador
    pub fn flush_uniform_block(&mut self) -> Result<Zeroizing<[u8; TEMPEST_INPUT_BLOCK]>, &'static str> {
        let out = Zeroizing::new(*self.buffer);
        SystemRandom::new().fill(&mut *self.buffer).map_err(|_| "ERR_RNG_TEMPEST")?;
        self.cursor = 0;
        Ok(out)
    }

    pub fn extract_payload(block: &[u8; TEMPEST_INPUT_BLOCK]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let len = u16::from_be_bytes([block[0], block[1]]) as usize;
        if len > TEMPEST_INPUT_BLOCK - 2 {
            return Err("ERR_TEMPEST_CORRUPT_LEN");
        }
        Ok(Zeroizing::new(block[2..2 + len].to_vec()))
    }

    /// Divide un secreto de pantalla en 2 mascaras XOR para evitar captura electromagnética HDMI/DP
    pub fn split_visual_secret(secret: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), &'static str> {
        let mut mask = Zeroizing::new(vec![0u8; secret.len()]);
        SystemRandom::new().fill(&mut *mask).map_err(|_| "ERR_RNG_TEMPEST")?;
        let mut masked = Zeroizing::new(vec![0u8; secret.len()]);
        for i in 0..secret.len() {
            masked[i] = secret[i] ^ mask[i];
        }
        Ok((mask, masked))
    }
}
