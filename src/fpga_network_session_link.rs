//! Enlace Directo FPGA Fisica <-> Tunel de Transporte PQC (HPQC-NEXUS V71.0.0)
//! Ninguna sesion de red puede derivar su llave maestra si el silicio FPGA no responde.
//! Cifrado autenticado AES-256-GCM con nonce unico por trama y vinculacion AAD al KeyID.

use crate::fpga_serial_bridge::run_fpga_bridge_session;
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

pub struct HardwareBoundNetworkSession {
    pub port_used: String,
    pub session_key_id: [u8; 4],
    session_master_key: Zeroizing<[u8; 32]>,
}

impl HardwareBoundNetworkSession {
    pub fn establish_with_fpga(
        port: &str,
        auth_key: &[u8; 32],
        ephemeral_seed: &[u8; 32],
        peer_nonce: &[u8; 32],
    ) -> Result<Self, &'static str> {
        let status = run_fpga_bridge_session(port, auth_key, ephemeral_seed, peer_nonce)?;
        if !status.arx_verified_match || !status.seed_loaded {
            return Err("ERR_NET_LINK_FPGA_ATTESTATION_FAILED");
        }

        let k = hmac::Key::new(hmac::HMAC_SHA384, auth_key);
        let mut msg = Vec::with_capacity(40);
        msg.extend_from_slice(b"HPQC-NEXUS-V71-FPGA-NET-KEY");
        msg.extend_from_slice(&status.digest_prefix);
        let tag = hmac::sign(&k, &msg);
        let mut derived = Zeroizing::new([0u8; 32]);
        derived.copy_from_slice(&tag.as_ref()[..32]);

        Ok(Self {
            port_used: status.target_port,
            session_key_id: status.digest_prefix,
            session_master_key: derived,
        })
    }

    /// Formato de salida: [4B KeyID | 12B Nonce | Ciphertext + 16B GCM Tag]
    pub fn seal_network_frame(&self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut nonce_bytes = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| "ERR_FPGA_NET_RNG")?;

        let unbound = UnboundKey::new(&AES_256_GCM, &*self.session_master_key)
            .map_err(|_| "ERR_FPGA_NET_KEY")?;
        let cipher = LessSafeKey::new(unbound);

        let mut aad_bytes = [0u8; 16];
        aad_bytes[..4].copy_from_slice(&self.session_key_id);
        aad_bytes[4..16].copy_from_slice(&nonce_bytes);

        let mut buf = plaintext.to_vec();
        cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad_bytes),
                &mut buf,
            )
            .map_err(|_| "ERR_FPGA_NET_SEAL")?;

        let mut out = Vec::with_capacity(16 + buf.len());
        out.extend_from_slice(&self.session_key_id);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    pub fn open_network_frame(&self, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if frame.len() < 32 || frame[..4] != self.session_key_id {
            return Err("ERR_FPGA_NET_INVALID_HEADER");
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&frame[4..16]);

        let mut aad_bytes = [0u8; 16];
        aad_bytes[..4].copy_from_slice(&self.session_key_id);
        aad_bytes[4..16].copy_from_slice(&nonce_bytes);

        let unbound = UnboundKey::new(&AES_256_GCM, &*self.session_master_key)
            .map_err(|_| "ERR_FPGA_NET_KEY")?;
        let cipher = LessSafeKey::new(unbound);

        let mut buf = Zeroizing::new(frame[16..].to_vec());
        let pt = cipher
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad_bytes),
                &mut buf,
            )
            .map_err(|_| "ERR_FPGA_NET_AUTH_FAILED")?;

        let len = pt.len();
        buf.truncate(len);
        Ok(buf)
    }
}
