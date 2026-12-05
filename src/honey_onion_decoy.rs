//! Cifrado en Cebolla con Honey-Data y Esteganografia en Ruido de Fondo (V30.0.0 - Capa 2)
use ring::{aead, rand::{SecureRandom, SystemRandom}};
use zeroize::Zeroizing;

pub struct HoneyOnionPacket {
    pub capa_senuelo_externa: Vec<u8>,
    pub portadora_estego_ruido: Vec<u8>,
    pub nonce_senuelo: [u8; 12],
    pub nonce_real: [u8; 12],
}

impl HoneyOnionPacket {
    pub fn seal_with_honey_decoy(
        clave_senuelo: &[u8; 32], clave_mision_real: &[u8; 32],
        mensaje_senuelo_falso: &[u8], orden_real_secreta: &[u8],
    ) -> Result<Self, &'static str> {
        let rng = SystemRandom::new();
        let (mut n_decoy, mut n_real) = ([0u8; 12], [0u8; 12]);
        rng.fill(&mut n_decoy).map_err(|_| "ERR_RNG")?;
        rng.fill(&mut n_real).map_err(|_| "ERR_RNG")?;

        let k_d = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, clave_senuelo).map_err(|_| "ERR_KEY")?);
        let mut buf_decoy = mensaje_senuelo_falso.to_vec();
        k_d.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(n_decoy), aead::Aad::from(b"HONEY-OUTER"), &mut buf_decoy).map_err(|_| "ERR_SEAL")?;

        let (mut ruido_a, mut ruido_b) = ([0u8; 64], [0u8; 64]);
        rng.fill(&mut ruido_a).map_err(|_| "ERR_RNG")?;
        rng.fill(&mut ruido_b).map_err(|_| "ERR_RNG")?;

        let k_r = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, clave_mision_real).map_err(|_| "ERR_KEY")?);
        let mut ct_real = orden_real_secreta.to_vec();
        k_r.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(n_real), aead::Aad::from(&ruido_a), &mut ct_real).map_err(|_| "ERR_SEAL")?;

        let mut portadora = Vec::with_capacity(128 + ct_real.len());
        portadora.extend_from_slice(&ruido_a);
        portadora.extend_from_slice(&ct_real);
        portadora.extend_from_slice(&ruido_b);
        Ok(Self { capa_senuelo_externa: buf_decoy, portadora_estego_ruido: portadora, nonce_senuelo: n_decoy, nonce_real: n_real })
    }

    pub fn open_real_hidden_order(&self, clave_mision_real: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if self.portadora_estego_ruido.len() < 144 { return Err("ERR_STEGO_SHORT"); }
        let ruido_a = &self.portadora_estego_ruido[..64];
        let mut ct = self.portadora_estego_ruido[64..self.portadora_estego_ruido.len() - 64].to_vec();
        let k_r = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, clave_mision_real).map_err(|_| "ERR_KEY")?);
        let pt = k_r.open_in_place(aead::Nonce::assume_unique_for_key(self.nonce_real), aead::Aad::from(ruido_a), &mut ct).map_err(|_| "ERR_STEGO_AUTH_FAILED")?;
        Ok(Zeroizing::new(pt.to_vec()))
    }
}

impl HoneyOnionPacket {
    /// Incrusta los bits de la orden real cifrada despues del texto senuelo legible,
    /// manteniendo el mensaje trampa 100% intacto sin corrupcion ASCII.
    pub fn seal_embedded_stego_decoy(
        clave_senuelo: &[u8; 32],
        clave_mision_real: &[u8; 32],
        texto_senuelo_convincente: &[u8],
        orden_real_secreta: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let rng = SystemRandom::new();
        let mut nonce = [0u8; 12];
        rng.fill(&mut nonce).map_err(|_| "ERR_RNG")?;

        let k_r = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, clave_mision_real).map_err(|_| "ERR_KEY")?);
        let mut ct_real = orden_real_secreta.to_vec();
        k_r.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(b"STEGO-LSB"), &mut ct_real)
            .map_err(|_| "ERR_SEAL")?;

        let total_bits = (12 + ct_real.len()) * 8;
        let tail_len = total_bits + 64;
        let mut carrier = Zeroizing::new(vec![0u8; texto_senuelo_convincente.len() + tail_len]);
        rng.fill(&mut *carrier).map_err(|_| "ERR_RNG")?;
        carrier[..texto_senuelo_convincente.len()].copy_from_slice(texto_senuelo_convincente);

        let mut secret_stream = Vec::with_capacity(12 + ct_real.len());
        secret_stream.extend_from_slice(&nonce);
        secret_stream.extend_from_slice(&ct_real);

        let base = texto_senuelo_convincente.len();
        for (bit_idx, byte) in secret_stream.iter().enumerate() {
            for b in 0..8 {
                let bit = (byte >> b) & 1;
                let pos = (bit_idx * 8 + b) ^ (clave_senuelo[bit_idx % 32] as usize & 0x07);
                let target = base + (pos % tail_len);
                carrier[target] = (carrier[target] & 0xFE) | bit;
            }
        }
        Ok(carrier)
    }

    pub fn extract_embedded_stego_decoy(
        carrier: &[u8],
        decoy_prefix_len: usize,
        clave_senuelo: &[u8; 32],
        clave_mision_real: &[u8; 32],
        expected_real_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let stream_len = 12 + expected_real_len + 16;
        if carrier.len() < decoy_prefix_len + stream_len * 8 {
            return Err("ERR_CARRIER_TOO_SMALL");
        }
        let tail = &carrier[decoy_prefix_len..];
        let mut recovered = vec![0u8; stream_len];
        for bit_idx in 0..stream_len {
            let mut acc = 0u8;
            for b in 0..8 {
                let pos = (bit_idx * 8 + b) ^ (clave_senuelo[bit_idx % 32] as usize & 0x07);
                let bit = tail[pos % tail.len()] & 1;
                acc |= bit << b;
            }
            recovered[bit_idx] = acc;
        }
        let nonce: [u8; 12] = recovered[..12].try_into().map_err(|_| "ERR_NONCE")?;
        let mut ct = recovered[12..].to_vec();
        let k_r = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, clave_mision_real).map_err(|_| "ERR_KEY")?);
        let pt = k_r.open_in_place(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(b"STEGO-LSB"), &mut ct)
            .map_err(|_| "ERR_STEGO_LSB_AUTH_FAILED")?;
        Ok(Zeroizing::new(pt.to_vec()))
    }
}
