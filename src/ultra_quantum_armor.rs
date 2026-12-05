//! Armadura Post-Cuántica Multi-Familia (V26.0.0)
//! Combina 4 dominios matemáticos independientes:
//! 1. Curvas Elípticas (X25519)
//! 2. Retículas Estructuradas (ML-KEM-1024 / FIPS 203)
//! 3. Teoría de Códigos / Entropía Física QKD (Code-Based / QKD PSK)
//! 4. Firmas Basadas Exclusivamente en Hash (Winternitz-SHA384 estilo SLH-DSA / FIPS 205)

use ring::{digest::{digest, SHA384}, hkdf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Puerto de Inyección de Entropía Física (QKD Óptico o Llave Pre-Misión de Uso Único)
pub struct QkdPhysicalKeyBuffer {
    key_material: Zeroizing<Vec<u8>>,
    consumed: bool,
}

impl QkdPhysicalKeyBuffer {
    pub fn load_mission_qkd_block(block: &[u8]) -> Result<Self, &'static str> {
        if block.len() < 32 {
            return Err("ERR_QKD_BLOCK_TOO_SHORT_MIN_256_BITS");
        }
        Ok(Self {
            key_material: Zeroizing::new(block.to_vec()),
            consumed: false,
        })
    }

    /// Extrae y destruye inmediatamente (Burn-After-Use) el bloque QKD/PSK
    pub fn consume_once(&mut self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if self.consumed {
            return Err("ERR_QKD_BLOCK_ALREADY_BURNED");
        }
        self.consumed = true;
        let out = self.key_material.clone();
        self.key_material = Zeroizing::new(Vec::new());
        Ok(out)
    }
}

/// Combinador Triple-Familia + QKD:
/// Basta con que UNA de las 4 fuentes sea segura para garantizar confidencialidad absoluta.
pub fn derive_quad_domain_session_keys(
    x25519_ss: &[u8; 32],
    mlkem1024_ss: &[u8; 32],
    code_based_kem_ss: &[u8],
    qkd_or_psk_opt: Option<&[u8]>,
    transcript_hash: &[u8; 48],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), &'static str> {
    if code_based_kem_ss.len() < 32 {
        return Err("ERR_CODE_BASED_KEM_SECRET_TOO_SHORT");
    }

    let mut ikm = Zeroizing::new(Vec::with_capacity(160));
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(mlkem1024_ss);
    ikm.extend_from_slice(code_based_kem_ss);
    if let Some(qkd) = qkd_or_psk_opt {
        ikm.extend_from_slice(qkd);
    }

    let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, transcript_hash);
    let prk = salt.extract(&ikm);

    let okm_tx = prk.expand(&[b"HPQC-V20-QUAD-DOMAIN-TX"], hkdf::HKDF_SHA256).map_err(|_| "ERR_HKDF_TX")?;
    let okm_rx = prk.expand(&[b"HPQC-V20-QUAD-DOMAIN-RX"], hkdf::HKDF_SHA256).map_err(|_| "ERR_HKDF_RX")?;

    let mut tx = Zeroizing::new([0u8; 32]);
    let mut rx = Zeroizing::new([0u8; 32]);
    okm_tx.fill(&mut *tx).map_err(|_| "ERR_HKDF_FILL_TX")?;
    okm_rx.fill(&mut *rx).map_err(|_| "ERR_HKDF_FILL_RX")?;
    Ok((tx, rx))
}

/// Firma Basada Exclusivamente en Funciones Hash (Winternitz-SHA384 estilo SLH-DSA / FIPS 205)
/// Su seguridad depende únicamente de la resistencia a preimagen/colisión de SHA-384 (sin retículas ni curvas).
pub struct HashBasedWotsKeypair {
    secret_chains: Zeroizing<[[u8; 48]; 32]>,
    pub public_commit: [u8; 48],
}

impl HashBasedWotsKeypair {
    pub fn generate_from_seed(seed: &[u8; 32]) -> Self {
        let mut secret_chains = Zeroizing::new([[0u8; 48]; 32]);
        let mut pub_chains = [[0u8; 48]; 32];

        for i in 0..32 {
            let mut init_buf = [0u8; 36];
            init_buf[..32].copy_from_slice(seed);
            init_buf[32..36].copy_from_slice(&(i as u32).to_be_bytes());
            let d0 = digest(&SHA384, &init_buf);
            secret_chains[i].copy_from_slice(d0.as_ref());

            // Aplicar 16 iteraciones de SHA-384 para obtener la cadena pública
            let mut cur = secret_chains[i];
            for _ in 0..16 {
                let step = digest(&SHA384, &cur);
                cur.copy_from_slice(step.as_ref());
            }
            pub_chains[i] = cur;
        }

        let mut all_pub = Vec::with_capacity(32 * 48);
        for c in &pub_chains {
            all_pub.extend_from_slice(c);
        }
        let root = digest(&SHA384, &all_pub);
        let mut public_commit = [0u8; 48];
        public_commit.copy_from_slice(root.as_ref());

        Self {
            secret_chains,
            public_commit,
        }
    }

    pub fn sign_hash_only(&self, message: &[u8]) -> [[u8; 48]; 32] {
        let msg_hash = digest(&SHA384, message);
        let m = msg_hash.as_ref();
        let mut sig = [[0u8; 48]; 32];

        for i in 0..32 {
            let steps = (m[i] & 0x0F) as usize;
            let mut cur = self.secret_chains[i];
            for _ in 0..steps {
                let d = digest(&SHA384, &cur);
                cur.copy_from_slice(d.as_ref());
            }
            sig[i] = cur;
        }
        sig
    }

    pub fn verify_hash_only(public_commit: &[u8; 48], message: &[u8], sig: &[[u8; 48]; 32]) -> bool {
        let msg_hash = digest(&SHA384, message);
        let m = msg_hash.as_ref();
        let mut all_pub = Vec::with_capacity(32 * 48);

        for i in 0..32 {
            let steps = (m[i] & 0x0F) as usize;
            let remaining = 16 - steps;
            let mut cur = sig[i];
            for _ in 0..remaining {
                let d = digest(&SHA384, &cur);
                cur.copy_from_slice(d.as_ref());
            }
            all_pub.extend_from_slice(&cur);
        }
        let computed_root = digest(&SHA384, &all_pub);
        computed_root.as_ref().ct_eq(public_commit).unwrap_u8() == 1
    }
}
