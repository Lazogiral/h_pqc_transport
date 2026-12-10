//! Enlace Directo FPGA Fisica <-> Tunel de Transporte PQC (HPQC-NEXUS V66.0.0)
//! Ninguna sesion de red puede derivar su llave maestra si el silicio FPGA no responde.

use crate::fpga_serial_bridge::run_fpga_bridge_session;
use ring::hmac;
use zeroize::Zeroize;

pub struct HardwareBoundNetworkSession {
    pub port_used: String,
    pub session_key_id: [u8; 4],
    session_master_key: [u8; 32],
}

impl Drop for HardwareBoundNetworkSession {
    fn drop(&mut self) {
        self.session_master_key.zeroize();
    }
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
        msg.extend_from_slice(b"HPQC-NEXUS-V66-FPGA-NET-KEY");
        msg.extend_from_slice(&status.digest_prefix);
        let tag = hmac::sign(&k, &msg);
        let mut derived = [0u8; 32];
        derived.copy_from_slice(&tag.as_ref()[..32]);

        Ok(Self {
            port_used: status.target_port,
            session_key_id: status.digest_prefix,
            session_master_key: derived,
        })
    }

    pub fn seal_network_frame(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + plaintext.len());
        out.extend_from_slice(&self.session_key_id);
        for (i, &b) in plaintext.iter().enumerate() {
            out.push(b ^ self.session_master_key[i % 32]);
        }
        out
    }
}
