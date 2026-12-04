//! Camuflaje Espectral de Protocolo (Covert Protocol Mimicry - V23.0.0)
//! Encapsula celdas isócronas HPQC-NEXUS de 1,024B bajo perfiles QUIC Short-Header (RFC 9000)
//! o Telemetría Satelital Estándar para atravesar cortafuegos DPI que bloquean UDP anómalo.

use ring::hmac;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CovertMimicryProfile {
    QuicRfc9000ShortHeader,
    IndustrialTelemetryFrame,
}

pub struct CovertProtocolCamouflage {
    transec_seed: [u8; 32],
    pub profile: CovertMimicryProfile,
}

impl CovertProtocolCamouflage {
    pub fn new(transec_seed: [u8; 32], profile: CovertMimicryProfile) -> Self {
        Self { transec_seed, profile }
    }

    fn derive_ephemeral_conn_id(&self, epoch_step: u64) -> [u8; 8] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, &self.transec_seed);
        let tag = hmac::sign(&key, &epoch_step.to_be_bytes());
        let mut cid = [0u8; 8];
        cid.copy_from_slice(&tag.as_ref()[..8]);
        cid
    }

    /// Envuelve una celda de 1,024B en un paquete exterior indistinguible de QUIC/Telemetría estándar
    pub fn encapsulate_covert(&self, epoch_step: u64, inner_wire_1024: &[u8; 1024]) -> Vec<u8> {
        let cid = self.derive_ephemeral_conn_id(epoch_step);
        let mut out = Vec::with_capacity(1033);
        match self.profile {
            CovertMimicryProfile::QuicRfc9000ShortHeader => {
                // Header Form=0 (Short Header), Fixed Bit=1, Spin Bit=0 -> byte inicial 0x43 estándar QUIC
                out.push(0x43);
            }
            CovertMimicryProfile::IndustrialTelemetryFrame => {
                out.push(0x16); // Perfil TLS/DTLS Telemetry Record Header
            }
        }
        out.extend_from_slice(&cid);
        out.extend_from_slice(inner_wire_1024);
        out
    }

    /// Verifica el Connection ID efímero en tiempo constante y extrae la celda interna de 1,024B
    pub fn decapsulate_covert(&self, epoch_step: u64, outer_pkt: &[u8]) -> Result<[u8; 1024], &'static str> {
        if outer_pkt.len() != 1033 {
            return Err("ERR_COVERT_MIMICRY_INVALID_LENGTH");
        }
        let expected_hdr = match self.profile {
            CovertMimicryProfile::QuicRfc9000ShortHeader => 0x43,
            CovertMimicryProfile::IndustrialTelemetryFrame => 0x16,
        };
        if outer_pkt[0] != expected_hdr {
            return Err("ERR_COVERT_MIMICRY_HEADER_MISMATCH");
        }
        let expected_cid = self.derive_ephemeral_conn_id(epoch_step);
        if outer_pkt[1..9].ct_eq(&expected_cid).unwrap_u8() != 1 {
            return Err("ERR_COVERT_MIMICRY_SPOOFED_CONNECTION_ID");
        }
        let mut inner = [0u8; 1024];
        inner.copy_from_slice(&outer_pkt[9..1033]);
        Ok(inner)
    }
}
