//! Morfismo de Trafico y Flujo Fantasma Continuo (V30.0.0 - Capa 1)
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

pub const MORPH_CELL_SIZE: usize = 1024;

pub struct GhostTrafficMorpher {
    pub celdas_fantasma_emitidas: u64,
    pub celdas_reales_emitidas: u64,
}

impl GhostTrafficMorpher {
    pub fn new() -> Self {
        Self { celdas_fantasma_emitidas: 0, celdas_reales_emitidas: 0 }
    }

    pub fn next_isochronous_cell(&mut self, orden_pendiente: Option<&[u8]>) -> Result<Zeroizing<[u8; MORPH_CELL_SIZE]>, &'static str> {
        let mut celda = Zeroizing::new([0u8; MORPH_CELL_SIZE]);
        SystemRandom::new().fill(&mut *celda).map_err(|_| "ERR_RNG_MORPH")?;
        if let Some(datos) = orden_pendiente {
            if datos.len() > MORPH_CELL_SIZE - 3 { return Err("ERR_MORPH_PAYLOAD_TOO_LARGE"); }
            celda[0] = 0xA1;
            let len_be = (datos.len() as u16).to_be_bytes();
            celda[1] = len_be[0];
            celda[2] = len_be[1];
            celda[3..3 + datos.len()].copy_from_slice(datos);
            self.celdas_reales_emitidas += 1;
        } else {
            self.celdas_fantasma_emitidas += 1;
        }
        Ok(celda)
    }
}

impl GhostTrafficMorpher {
    /// Genera un retardo aleatorio uniforme en [min_us, max_us] microsegundos sin sesgo de modulo
    /// para destruir cualquier firma periodica (FFT) en el ritmo de transmision.
    pub fn next_cryptographic_jitter_delay(min_us: u64, max_us: u64) -> Result<std::time::Duration, &'static str> {
        if min_us > max_us {
            return Err("ERR_INVALID_JITTER_BOUNDS");
        }
        let span = max_us - min_us + 1;
        let rng = SystemRandom::new();
        let limit = u64::MAX - (u64::MAX % span);
        let mut buf = [0u8; 8];
        loop {
            rng.fill(&mut buf).map_err(|_| "ERR_RNG_JITTER")?;
            let val = u64::from_le_bytes(buf);
            if val < limit {
                return Ok(std::time::Duration::from_micros(min_us + (val % span)));
            }
        }
    }

    /// Emite una celda isocrona de 1024B aplicando la espera aleatoria de microsegundos
    pub fn emit_with_temporal_jitter(
        &mut self,
        orden_pendiente: Option<&[u8]>,
        min_us: u64,
        max_us: u64,
    ) -> Result<(Zeroizing<[u8; MORPH_CELL_SIZE]>, std::time::Duration), &'static str> {
        let delay = Self::next_cryptographic_jitter_delay(min_us, max_us)?;
        std::thread::sleep(delay);
        let cell = self.next_isochronous_cell(orden_pendiente)?;
        Ok((cell, delay))
    }
}

impl GhostTrafficMorpher {
    /// Distribucion Gaussiana (aproximacion Irwin-Hall de 12 muestras criptograficas)
    /// para variar tanto la longitud del paquete [520..1380B] como el retardo temporal.
    pub fn next_gaussian_chameleon_packet(
        &mut self,
        orden_real: Option<&[u8]>,
        media_us: u64,
        desviacion_us: u64,
    ) -> Result<(Zeroizing<Vec<u8>>, std::time::Duration), &'static str> {
        let rng = SystemRandom::new();
        let mut muestras = [0u16; 12];
        let mut raw = [0u8; 24];
        rng.fill(&mut raw).map_err(|_| "ERR_RNG_GAUSS")?;
        for i in 0..12 {
            muestras[i] = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
        }
        // Suma normalizada en [0..12*65535], centrada en 6*65535 (campana de Gauss discreta)
        let suma: u64 = muestras.iter().map(|&x| x as u64).sum();
        let norm_0_to_1000 = (suma * 1000) / (12 * 65535); // campana centrada en ~500

        let min_len = 520usize;
        let max_len = 1380usize;
        let payload_len = orden_real.map(|d| d.len()).unwrap_or(0);
        if payload_len + 4 > max_len {
            return Err("ERR_GAUSS_PAYLOAD_TOO_LARGE");
        }
        let target_len = (min_len + ((max_len - min_len) * (norm_0_to_1000 as usize)) / 1000)
            .max(payload_len + 4);

        let mut pkt = Zeroizing::new(vec![0u8; target_len]);
        rng.fill(&mut *pkt).map_err(|_| "ERR_RNG_GAUSS_FILL")?;
        if let Some(datos) = orden_real {
            pkt[0] = 0xC7;
            let lb = (datos.len() as u16).to_be_bytes();
            pkt[1] = lb[0];
            pkt[2] = lb[1];
            pkt[3..3 + datos.len()].copy_from_slice(datos);
            self.celdas_reales_emitidas += 1;
        } else {
            pkt[0] &= 0x7F; // bit alto 0 -> paquete fantasma indistinguible en entropia
            self.celdas_fantasma_emitidas += 1;
        }

        // Retardo gaussiano centrado en media_us +- desviacion_us
        let delta = ((norm_0_to_1000 as i64 - 500) * (desviacion_us as i64)) / 250;
        let delay_us = (media_us as i64 + delta).max(10) as u64;
        Ok((pkt, std::time::Duration::from_micros(delay_us)))
    }
}
