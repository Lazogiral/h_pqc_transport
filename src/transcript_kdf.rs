//! Enlazado Criptografico de Transcripcion (Transcript Binding) y Confirmacion de Clave (V93.0.0)
//! Vincula version de protocolo, suites negociadas, claves publicas efimeras, raiz Merkle WOTS+
//! y secretos compartidos hibridos (PQC + Clasico + Quórum) mediante SHA-384 y HKDF-SHA384.

use ring::{
    digest::{Context, SHA384},
    hkdf::{Salt, HKDF_SHA384},
    hmac,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Acumulador incremental de transcripcion resistente a ataques de extension o ambiguedad de limites.
pub struct HandshakeTranscript {
    ctx: Context,
}

impl HandshakeTranscript {
    pub fn new(protocol_version: &str) -> Self {
        let mut ctx = Context::new(&SHA384);
        ctx.update(b"HPQC-NEXUS-TRANSCRIPT-V93\x00");
        Self::feed_field(&mut ctx, b"PROTOCOL_VERSION", protocol_version.as_bytes());
        Self { ctx }
    }

    fn feed_field(ctx: &mut Context, label: &[u8], data: &[u8]) {
        ctx.update(&(label.len() as u32).to_be_bytes());
        ctx.update(label);
        ctx.update(&(data.len() as u32).to_be_bytes());
        ctx.update(data);
    }

    pub fn append_message(&mut self, label: &[u8], payload: &[u8]) {
        Self::feed_field(&mut self.ctx, label, payload);
    }

    pub fn append_ephemeral_keys(
        &mut self,
        initiator_pqc_pk: &[u8],
        initiator_classical_pk: &[u8],
        responder_pqc_ct_or_pk: &[u8],
        responder_classical_pk: &[u8],
    ) {
        self.append_message(b"INIT_PQC_PK", initiator_pqc_pk);
        self.append_message(b"INIT_ECDH_PK", initiator_classical_pk);
        self.append_message(b"RESP_PQC_PAYLOAD", responder_pqc_ct_or_pk);
        self.append_message(b"RESP_ECDH_PK", responder_classical_pk);
    }

    pub fn append_merkle_root(&mut self, merkle_root: &[u8; 48]) {
        self.append_message(b"WOTS_MERKLE_ROOT", merkle_root);
    }

    pub fn finalize_hash(&self) -> [u8; 48] {
        let digest = self.ctx.clone().finish();
        let mut out = [0u8; 48];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

pub struct BoundHybridSessionKeys {
    pub transcript_hash: [u8; 48],
    pub c2s_aead_key: Zeroizing<[u8; 32]>,
    pub s2c_aead_key: Zeroizing<[u8; 32]>,
    pub cascade_master_secret: Zeroizing<[u8; 32]>,
    pub fpga_bus_auth_key: Zeroizing<[u8; 32]>,
    c2s_confirm_key: Zeroizing<[u8; 32]>,
    s2c_confirm_key: Zeroizing<[u8; 32]>,
}

impl BoundHybridSessionKeys {
    /// Deriva todas las claves de sesion vinculadas al `transcript_hash` completo.
    /// `shared_secrets` acepta multiples secretos independientes (ej. [ss_mlkem, ss_x25519, ss_quorum]).
    pub fn derive_from_transcript(
        transcript: &HandshakeTranscript,
        shared_secrets: &[&[u8]],
    ) -> Result<Self, &'static str> {
        if shared_secrets.is_empty() {
            return Err("ERR_EMPTY_SHARED_SECRETS");
        }

        let transcript_hash = transcript.finalize_hash();

        // Combinar todos los secretos compartidos con longitud explicita para evitar colisiones
        let mut ikm = Zeroizing::new(Vec::new());
        for ss in shared_secrets {
            if ss.is_empty() {
                return Err("ERR_ZERO_LENGTH_SECRET_COMPONENT");
            }
            ikm.extend_from_slice(&(ss.len() as u32).to_be_bytes());
            ikm.extend_from_slice(ss);
        }

        // El salt es el hash de toda la transcripcion del handshake
        let salt = Salt::new(HKDF_SHA384, &transcript_hash);
        let prk = salt.extract(&ikm);

        let expand_label = |label: &[u8]| -> Result<Zeroizing<[u8; 32]>, &'static str> {
            let info = [label, &transcript_hash[..]];
            let okm = prk
                .expand(&info, KeyLen32)
                .map_err(|_| "ERR_TRANSCRIPT_HKDF_EXPAND")?;
            let mut key = Zeroizing::new([0u8; 32]);
            okm.fill(&mut *key)
                .map_err(|_| "ERR_TRANSCRIPT_HKDF_FILL")?;
            Ok(key)
        };

        Ok(Self {
            transcript_hash,
            c2s_aead_key: expand_label(b"HPQC-V93-C2S-AEAD")?,
            s2c_aead_key: expand_label(b"HPQC-V93-S2C-AEAD")?,
            cascade_master_secret: expand_label(b"HPQC-V93-CASCADE-MASTER")?,
            fpga_bus_auth_key: expand_label(b"HPQC-V93-FPGA-BUS-MAC")?,
            c2s_confirm_key: expand_label(b"HPQC-V93-C2S-KEY-CONFIRM")?,
            s2c_confirm_key: expand_label(b"HPQC-V93-S2C-KEY-CONFIRM")?,
        })
    }

    pub fn compute_initiator_confirm_mac(&self) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, &*self.c2s_confirm_key);
        let tag = hmac::sign(&key, &self.transcript_hash);
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag.as_ref()[..32]);
        out
    }

    pub fn verify_initiator_confirm_mac(&self, received_mac: &[u8; 32]) -> bool {
        let expected = self.compute_initiator_confirm_mac();
        expected.ct_eq(received_mac).unwrap_u8() == 1
    }

    pub fn compute_responder_confirm_mac(&self) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, &*self.s2c_confirm_key);
        let tag = hmac::sign(&key, &self.transcript_hash);
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag.as_ref()[..32]);
        out
    }

    pub fn verify_responder_confirm_mac(&self, received_mac: &[u8; 32]) -> bool {
        let expected = self.compute_responder_confirm_mac();
        expected.ct_eq(received_mac).unwrap_u8() == 1
    }
}
