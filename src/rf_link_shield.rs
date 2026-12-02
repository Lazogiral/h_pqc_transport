//! Fortalecimiento de Retaguardia: Cifrado Capa 2 estilo MACsec (IEEE 802.1AE),
//! Coordinación FHSS (Salto de Frecuencia Radio) y Control Adaptativo Anti-Jamming.

use ring::{aead, hmac, rand::{SecureRandom, SystemRandom}};

pub const MACSEC_ETHERTYPE: [u8; 2] = [0x88, 0xE5];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElectronicWarfareProfile {
    NominalCbr50ms,
    HighInterferenceFec100ms,
    SevereJammingSurvival250ms,
}

/// Detector Adaptativo de Jamming: ajusta cadencia y redundancia según pérdida de paquetes
pub struct AdaptiveJammingController {
    pub profile: ElectronicWarfareProfile,
    window_sent: u32,
    window_lost: u32,
}

impl AdaptiveJammingController {
    pub fn new() -> Self {
        Self {
            profile: ElectronicWarfareProfile::NominalCbr50ms,
            window_sent: 0,
            window_lost: 0,
        }
    }

    pub fn record_link_sample(&mut self, sent: u32, lost: u32) -> ElectronicWarfareProfile {
        self.window_sent = self.window_sent.saturating_add(sent);
        self.window_lost = self.window_lost.saturating_add(lost);

        if self.window_sent >= 20 {
            let loss_pct = (self.window_lost * 100) / self.window_sent;
            self.profile = if loss_pct >= 45 {
                ElectronicWarfareProfile::SevereJammingSurvival250ms
            } else if loss_pct >= 15 {
                ElectronicWarfareProfile::HighInterferenceFec100ms
            } else {
                ElectronicWarfareProfile::NominalCbr50ms
            };
            self.window_sent = 0;
            self.window_lost = 0;
        }
        self.profile
    }

    pub fn active_tick_ms(&self) -> u64 {
        match self.profile {
            ElectronicWarfareProfile::NominalCbr50ms => 50,
            ElectronicWarfareProfile::HighInterferenceFec100ms => 100,
            ElectronicWarfareProfile::SevereJammingSurvival250ms => 250,
        }
    }
}

/// Coordinador FHSS (Salto de Frecuencia Radio): deriva canal RF sincronizado con época TRANSEC
pub struct FhssRadioCoordinator {
    hop_seed: [u8; 32],
    num_channels: u32,
}

impl FhssRadioCoordinator {
    pub fn new(hop_seed: [u8; 32], num_channels: u32) -> Self {
        Self {
            hop_seed,
            num_channels: num_channels.max(1),
        }
    }

    pub fn active_rf_channel(&self, monotonic_epoch_step: u64) -> u32 {
        let key = hmac::Key::new(hmac::HMAC_SHA384, &self.hop_seed);
        let tag = hmac::sign(&key, &monotonic_epoch_step.to_be_bytes());
        let bytes = tag.as_ref();
        let raw = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        raw % self.num_channels
    }
}

/// Encapsulador de Trama Ethernet Capa 2 estilo MACsec (IEEE 802.1AE) para ocultar metadatos L2/L3
pub fn seal_macsec_l2_frame(
    l2_key: &[u8; 32],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    l3_payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let mut iv = [0u8; 12];
    SystemRandom::new().fill(&mut iv).map_err(|_| "ERR_MACSEC_RNG")?;

    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, l2_key).map_err(|_| "ERR_MACSEC_KEY")?;
    let key = aead::LessSafeKey::new(unbound);
    let nonce = aead::Nonce::assume_unique_for_key(iv);

    let mut header = Vec::with_capacity(26);
    header.extend_from_slice(&dst_mac);
    header.extend_from_slice(&src_mac);
    header.extend_from_slice(&MACSEC_ETHERTYPE);
    header.extend_from_slice(&iv);

    let mut body = l3_payload.to_vec();
    key.seal_in_place_append_tag(nonce, aead::Aad::from(&header), &mut body)
        .map_err(|_| "ERR_MACSEC_SEAL")?;

    header.extend_from_slice(&body);
    Ok(header)
}

pub fn open_macsec_l2_frame(l2_key: &[u8; 32], eth_frame: &[u8]) -> Result<Vec<u8>, &'static str> {
    if eth_frame.len() < 42 || eth_frame[12..14] != MACSEC_ETHERTYPE {
        return Err("ERR_INVALID_MACSEC_FRAME");
    }
    let header = &eth_frame[..26];
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&eth_frame[14..26]);

    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, l2_key).map_err(|_| "ERR_MACSEC_KEY")?;
    let key = aead::LessSafeKey::new(unbound);
    let nonce = aead::Nonce::assume_unique_for_key(iv);

    let mut ciphertext = eth_frame[26..].to_vec();
    let pt = key
        .open_in_place(nonce, aead::Aad::from(header), &mut ciphertext)
        .map_err(|_| "ERR_MACSEC_AUTH_FAILED")?;
    Ok(pt.to_vec())
}
