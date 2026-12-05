//! Salto de Frecuencia Coordinado por Secreto Post-Cuantico ML-KEM-1024 (V35.0.0)
//! Calcula en cada ranura de microsegundos la portadora RF exacta mediante HKDF-SHA384.

use ring::hkdf::{Salt, HKDF_SHA384};

struct U64Len;
impl ring::hkdf::KeyType for U64Len {
    fn len(&self) -> usize { 8 }
}

pub struct PqcFhssFrequencyHopper {
    pqc_shared_secret: [u8; 32],
    base_freq_khz: u64,
    num_orthogonal_channels: u64,
}

impl Drop for PqcFhssFrequencyHopper {
    fn drop(&mut self) {
        for b in self.pqc_shared_secret.iter_mut() { *b = 0; }
    }
}

impl PqcFhssFrequencyHopper {
    pub fn new(pqc_shared_secret: [u8; 32], base_freq_khz: u64, num_orthogonal_channels: u64) -> Self {
        Self { pqc_shared_secret, base_freq_khz, num_orthogonal_channels: num_orthogonal_channels.max(1) }
    }

    /// Devuelve la frecuencia exacta (en kHz) para la ranura temporal de microsegundos indicada
    pub fn channel_freq_khz_for_slot(&self, microsecond_slot: u64) -> Result<u64, &'static str> {
        let salt = Salt::new(HKDF_SHA384, &microsecond_slot.to_be_bytes());
        let prk = salt.extract(&self.pqc_shared_secret);
        let okm = prk.expand(&[b"HPQC-NEXUS-FHSS-CARRIER-V35"], U64Len).map_err(|_| "ERR_FHSS_HKDF")?;
        let mut raw = [0u8; 8];
        okm.fill(&mut raw).map_err(|_| "ERR_FHSS_FILL")?;
        let channel_idx = u64::from_be_bytes(raw) % self.num_orthogonal_channels;
        Ok(self.base_freq_khz + channel_idx * 25) // Espaciado ortogonal de 25 kHz
    }
}

impl PqcFhssFrequencyHopper {
    /// Evita canales interferidos (lista negra dinamica) y devuelve ventana [-1, 0, +1] ante deriva de reloj
    pub fn adaptive_clean_channel_window(
        &self,
        microsecond_slot: u64,
        jammed_channels_khz: &[u64],
    ) -> Result<[u64; 3], &'static str> {
        let mut win = [0u64; 3];
        for (idx, delta) in [0u64, 1u64, 2u64].into_iter().enumerate() {
            let s = microsecond_slot.saturating_sub(1).saturating_add(delta);
            let mut freq = self.channel_freq_khz_for_slot(s)?;
            let mut probe = 0u64;
            while jammed_channels_khz.contains(&freq) && probe < self.num_orthogonal_channels {
                probe += 1;
                let offset = ((freq - self.base_freq_khz) / 25 + 1) % self.num_orthogonal_channels;
                freq = self.base_freq_khz + offset * 25;
            }
            win[idx] = freq;
        }
        Ok(win)
    }
}
