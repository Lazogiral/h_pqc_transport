//! Traffic Morphing de Envolvente Fija (256B) y Jitter Termico Gaussiano (HPQC-NEXUS V73.0.0)
//! Cabecera cifrada con mascara efimera derivada por SHA-384 para cero huella DPI.

use ring::{
    digest::{digest, SHA384},
    rand::{SecureRandom, SystemRandom},
};

pub const MORPHED_PACKET_SIZE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MorphedFrameKind {
    TacticalPayload,
    ThermalWhiteNoiseChaff,
}

pub struct ThermalTrafficMorpher {
    rng: SystemRandom,
    min_jitter_us: u64,
    max_jitter_us: u64,
}

impl ThermalTrafficMorpher {
    pub fn new(min_jitter_us: u64, max_jitter_us: u64) -> Self {
        Self {
            rng: SystemRandom::new(),
            min_jitter_us,
            max_jitter_us: max_jitter_us.max(min_jitter_us),
        }
    }

    /// Genera retardo temporal con distribucion Irwin-Hall (12 muestras) analoga al ruido termico
    pub fn sample_thermal_jitter_us(&self) -> Result<u64, &'static str> {
        let mut samples = [0u8; 12];
        self.rng.fill(&mut samples).map_err(|_| "ERR_RNG_JITTER")?;
        let sum: u32 = samples.iter().map(|&b| b as u32).sum();
        let span = self.max_jitter_us - self.min_jitter_us;
        let offset = ((sum as u64) * span) / 3060;
        Ok(self.min_jitter_us + offset)
    }

    /// Empaqueta payload real o ruido blanco en tramas de 256B con cabecera enmascarada (cero bytes fijos)
    pub fn morph_frame(
        &self,
        kind: MorphedFrameKind,
        payload: &[u8],
    ) -> Result<[u8; MORPHED_PACKET_SIZE], &'static str> {
        if payload.len() > MORPHED_PACKET_SIZE - 18 {
            return Err("ERR_MORPH_PAYLOAD_TOO_LARGE");
        }
        let mut frame = [0u8; MORPHED_PACKET_SIZE];
        self.rng.fill(&mut frame).map_err(|_| "ERR_RNG_CHAFF")?;

        // Los primeros 16 bytes son un salt aleatorio; derivamos una mascara para ocultar tipo y longitud
        let mask_digest = digest(&SHA384, &frame[..16]);
        let mask = mask_digest.as_ref();

        let raw_kind = match kind {
            MorphedFrameKind::TacticalPayload => 0xA1,
            MorphedFrameKind::ThermalWhiteNoiseChaff => 0x5E,
        };
        frame[16] = raw_kind ^ mask[0];
        frame[17] = (payload.len() as u8) ^ mask[1];

        if kind == MorphedFrameKind::TacticalPayload {
            frame[18..18 + payload.len()].copy_from_slice(payload);
        }
        Ok(frame)
    }
}
