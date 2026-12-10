//! Traffic Morphing de Envolvente Fija (256B) y Jitter Termico Gaussiano (HPQC-NEXUS V70.0.0)

use ring::rand::{SecureRandom, SystemRandom};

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
        Self { rng: SystemRandom::new(), min_jitter_us, max_jitter_us: max_jitter_us.max(min_jitter_us) }
    }

    /// Genera retardo temporal con distribucion Irwin-Hall (12 muestras) analoga al ruido termico
    pub fn sample_thermal_jitter_us(&self) -> Result<u64, &'static str> {
        let mut samples = [0u8; 12];
        self.rng.fill(&mut samples).map_err(|_| "ERR_RNG_JITTER")?;
        let sum: u32 = samples.iter().map(|&b| b as u32).sum(); // Media = 1530, Rango = 0..3060
        let span = self.max_jitter_us - self.min_jitter_us;
        let offset = ((sum as u64) * span) / 3060;
        Ok(self.min_jitter_us + offset)
    }

    /// Empaqueta payload real o ruido blanco (chaff) en tramas indistinguibles de exactamente 256 bytes
    pub fn morph_frame(&self, kind: MorphedFrameKind, payload: &[u8]) -> Result<[u8; MORPHED_PACKET_SIZE], &'static str> {
        if payload.len() > MORPHED_PACKET_SIZE - 4 {
            return Err("ERR_MORPH_PAYLOAD_TOO_LARGE");
        }
        let mut frame = [0u8; MORPHED_PACKET_SIZE];
        self.rng.fill(&mut frame).map_err(|_| "ERR_RNG_CHAFF")?;
        frame[0] = match kind {
            MorphedFrameKind::TacticalPayload => 0xA1,
            MorphedFrameKind::ThermalWhiteNoiseChaff => 0x5E,
        };
        frame[1] = payload.len() as u8;
        if kind == MorphedFrameKind::TacticalPayload {
            frame[4..4 + payload.len()].copy_from_slice(payload);
        }
        Ok(frame)
    }
}
