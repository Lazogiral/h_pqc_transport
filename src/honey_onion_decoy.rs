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
